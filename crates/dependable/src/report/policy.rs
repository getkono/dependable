//! Policy evaluation for CI gating.
//!
//! A [`Policy`] is the `[policy]` block of `.dependable.toml`: a set of rules a
//! project's dependencies must satisfy for CI to stay green. [`evaluate`] applies
//! it to a [`Report`] and returns a [`PolicyOutcome`] — the findings, in a stable
//! order, with a message for each.
//!
//! # Design
//!
//! - **The schema lives here**, in the crate that enforces it, and the CLI embeds
//!   it as a field on its config. The config file and the evaluator therefore
//!   cannot drift apart.
//! - **`deny_unknown_fields`**: a typo'd `max_cvvs` is an *error*, not a silently
//!   disabled security gate. A policy that exists is either enforced or it is an
//!   error.
//! - **Pure**: no IO, no exit codes, no knowledge of the terminal. The caller maps
//!   [`PolicyOutcome::has_violations`] onto its own exit status.

use std::cmp::Ordering;
use std::path::PathBuf;

use dependable_core::result::{Advisory, Severity};
use dependable_core::semver::normalize::normalize_version;
use dependable_core::semver::{compare_versions, maven, nuget, python};
use dependable_core::{CheckResult, Ecosystem, PackageSource, python_name};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::report::model::Report;
use crate::report::spdx;

/// The severity words [`Policy::fail_on_severity`] accepts, for error messages.
const SEVERITY_TOKENS: &str = "none, low, medium (moderate), high, critical";

/// The ecosystem words a `ecosystem = "..."` key accepts, for error messages.
const ECOSYSTEM_TOKENS: &str = "rust (cargo, crates.io), go (golang), \
npm (node, js, javascript), python (pypi, pip), php (composer, packagist), \
dart (pub, flutter), csharp (c#, dotnet, nuget), elixir (hex, mix), \
jvm (maven, kotlin, java), swift (swiftpm, spm)";

/// The CI gating rules read from the `[policy]` block of `.dependable.toml`.
///
/// Every field is optional and the default gates nothing, so adding the block is
/// always opt-in. `#[non_exhaustive]`: build with [`Policy::default`] and assign
/// fields, so later rules (license allowlists) are additive.
///
/// ```toml
/// [policy]
/// max_cvss = 7.0
/// max_major_behind = 2
/// unrated_advisories = "warn"
/// denied_packages = [{ ecosystem = "npm", name = "left-pad" }]
///
/// [[policy.minimum_versions]]
/// name = "openssl"
/// min_version = "0.10.64"
/// ```
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct Policy {
    /// Fail when a dependency carries an advisory whose CVSS base score is at or
    /// above this value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_cvss: Option<f64>,
    /// Fail at or above this named severity band. Ignored when [`Self::max_cvss`]
    /// is also set — a number is more precise than a word.
    #[serde(
        deserialize_with = "de_severity",
        serialize_with = "ser_severity",
        skip_serializing_if = "Option::is_none"
    )]
    pub fail_on_severity: Option<Severity>,
    /// Fail when a dependency is more than this many major versions behind the
    /// latest available release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_major_behind: Option<u64>,
    /// What to do about advisories that carry no CVSS score at all while a CVSS
    /// rule is in force. Defaults to [`UnratedPolicy::Fail`].
    #[serde(skip_serializing_if = "UnratedPolicy::is_default")]
    pub unrated_advisories: UnratedPolicy,
    /// SPDX license identifiers the declared license of every package must lie within,
    /// those only a lockfile names included. Judged on the version in use. Code in this
    /// repository is exempt.
    ///
    /// **Empty is inert**: with no entry the license rule does not run at all,
    /// [`Self::unknown_licenses`] included, so a project that has never asked for
    /// license policy never sees a license finding.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_licenses: Vec<String>,
    /// What to do about a package whose license is missing or unreadable while
    /// [`Self::allowed_licenses`] is in force. Defaults to
    /// [`UnknownLicensePolicy::Fail`].
    #[serde(skip_serializing_if = "UnknownLicensePolicy::is_default")]
    pub unknown_licenses: UnknownLicensePolicy,
    /// Packages that must not appear at all, whatever their version or source.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub denied_packages: Vec<PackageRef>,
    /// Floors a named package's version must meet.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub minimum_versions: Vec<MinimumVersion>,
}

impl Policy {
    /// Whether any rule is configured. A policy that gates nothing need not be
    /// evaluated at all.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.max_cvss.is_some()
            || self.fail_on_severity.is_some()
            || self.max_major_behind.is_some()
            || !self.allowed_licenses.is_empty()
            || !self.denied_packages.is_empty()
            || !self.minimum_versions.is_empty()
    }

    /// Whether a rule here can only be enforced with license collection on.
    ///
    /// The caller checks this **before** running: with collection off every
    /// license is `None`, so the gate would report every dependency under
    /// [`Self::unknown_licenses`] rather than measuring anything.
    #[must_use]
    pub fn requires_licenses(&self) -> bool {
        !self.allowed_licenses.is_empty()
    }

    /// Whether a rule here can only be enforced with vulnerability scanning on.
    ///
    /// The caller checks this **before** running: with scanning off every score
    /// is `None`, and [`evaluate`] cannot tell "no advisories were fetched" from
    /// "no advisories exist", so the gate would pass vacuously.
    #[must_use]
    pub fn requires_cvss(&self) -> bool {
        self.max_cvss.is_some() || self.fail_on_severity.is_some()
    }
}

/// A package named by a rule: a name, optionally scoped to one ecosystem.
///
/// Omitting `ecosystem` matches the name in every ecosystem, which is what a
/// polyglot repository usually wants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PackageRef {
    /// The ecosystem to scope the match to; `None` matches every ecosystem.
    #[serde(default, with = "eco_opt", skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<Ecosystem>,
    /// The package name, matched ASCII case-insensitively.
    pub name: String,
}

#[cfg(test)]
impl PackageRef {
    /// A reference to `name` in every ecosystem.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            ecosystem: None,
            name: name.into(),
        }
    }

    /// Scope this reference to a single ecosystem.
    #[must_use]
    pub fn in_ecosystem(mut self, ecosystem: Ecosystem) -> Self {
        self.ecosystem = Some(ecosystem);
        self
    }
}

/// A floor one package's version must meet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct MinimumVersion {
    /// The ecosystem to scope the match to; `None` matches every ecosystem.
    #[serde(default, with = "eco_opt", skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<Ecosystem>,
    /// The package name, matched ASCII case-insensitively.
    pub name: String,
    /// The lowest acceptable version.
    pub min_version: String,
    /// Why the floor exists. Echoed in the failure message, so a person reading
    /// a red build learns the reason without opening the config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[cfg(test)]
impl MinimumVersion {
    /// A floor of `min_version` for `name`, in every ecosystem.
    #[must_use]
    pub fn new(name: impl Into<String>, min_version: impl Into<String>) -> Self {
        Self {
            ecosystem: None,
            name: name.into(),
            min_version: min_version.into(),
            reason: None,
        }
    }

    /// Scope this floor to a single ecosystem.
    #[must_use]
    pub fn in_ecosystem(mut self, ecosystem: Ecosystem) -> Self {
        self.ecosystem = Some(ecosystem);
        self
    }

    /// Record why the floor exists.
    #[must_use]
    pub fn because(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

/// What to do with an advisory that carries no CVSS score while a CVSS rule is
/// in force.
///
/// The default is [`UnratedPolicy::Fail`]: an advisory nobody scored may be the worst one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnratedPolicy {
    /// Say nothing about unrated advisories.
    Ignore,
    /// Report them as warnings; the build still passes on them alone.
    Warn,
    /// Treat an unrated advisory as a violation.
    #[default]
    Fail,
}

impl UnratedPolicy {
    /// Whether this is the default, so serialization can omit it.
    #[must_use]
    pub fn is_default(&self) -> bool {
        matches!(self, UnratedPolicy::Fail)
    }
}

/// What to do with a dependency whose license is missing or unreadable while
/// `allowed_licenses` is in force.
///
/// Shaped like [`UnratedPolicy`] and defaulting the same way, but deliberately a
/// separate type: `UnratedPolicy` is named for advisories, and reusing it would
/// make one of the two config keys read as a lie.
///
/// The default is [`UnknownLicensePolicy::Fail`]: a license nobody could read is not one
/// on the list. Go, pub.dev and NuGet publish none here, so a project using them sets this.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnknownLicensePolicy {
    /// Say nothing about a license that could not be read.
    Ignore,
    /// Report it as a warning; the build still passes on it alone.
    Warn,
    /// Treat an unreadable license as a violation.
    #[default]
    Fail,
}

impl UnknownLicensePolicy {
    /// Whether this is the default, so serialization can omit it.
    #[must_use]
    pub fn is_default(&self) -> bool {
        matches!(self, UnknownLicensePolicy::Fail)
    }
}

/// Everything [`evaluate`] found, in a deterministic order.
///
/// Order is manifest order, then dependency order within a manifest, then rule
/// order — so two runs over the same report produce byte-identical output.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct PolicyOutcome {
    /// Warnings and violations, in evaluation order.
    pub findings: Vec<Finding>,
    /// How many dependencies were examined.
    pub evaluated: usize,
    /// Remarks about the policy itself (an overridden key, say) rather than
    /// about any one dependency.
    pub notes: Vec<String>,
    /// Rules that could not be applied for want of data. A policy that was not evaluated
    /// was not met.
    pub unmeasured: Vec<Unmeasured>,
}

/// One rule that could not be applied to one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmeasured {
    /// The rule.
    pub rule: Rule,
    /// The file the package is in.
    pub manifest: PathBuf,
    /// That file's ecosystem.
    pub ecosystem: Ecosystem,
    /// The line that states the version, counted from one, where the file has one.
    pub line: Option<usize>,
    /// The package.
    pub package: String,
    /// Which rule, and what was missing.
    pub why: String,
}

impl PolicyOutcome {
    /// Whether anything at [`Level::Violation`] was found — the caller's cue to
    /// fail the build.
    #[must_use]
    pub fn has_violations(&self) -> bool {
        self.violations().next().is_some()
    }

    /// Only the findings that fail the build.
    pub fn violations(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| matches!(f.level, Level::Violation))
    }

    #[cfg(test)]
    /// Only the findings that are advisory.
    pub fn warnings(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| matches!(f.level, Level::Warning))
    }

    /// How many findings fail the build.
    #[must_use]
    pub fn violation_count(&self) -> usize {
        self.violations().count()
    }
}

/// How seriously to take a [`Finding`].
///
/// `#[non_exhaustive]`: match with a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Level {
    /// Reported, but does not fail the build.
    Warning,
    /// Fails the build.
    Violation,
}

/// Which rule produced a [`Finding`].
///
/// `#[non_exhaustive]`: match with a wildcard arm, so a later rule (a license
/// allowlist) is additive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rule {
    /// [`Policy::max_cvss`].
    MaxCvss,
    /// [`Policy::fail_on_severity`].
    FailOnSeverity,
    /// [`Policy::max_major_behind`].
    MaxMajorBehind,
    /// [`Policy::denied_packages`].
    DeniedPackage,
    /// [`Policy::minimum_versions`].
    MinimumVersion,
    /// [`Policy::allowed_licenses`].
    License,
}

impl Rule {
    /// The configuration key this rule is spelled with.
    ///
    /// Returning the *key* rather than a prose name is what makes a red build
    /// actionable: the token in the message is the line to edit.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Rule::MaxCvss => "max_cvss",
            Rule::FailOnSeverity => "fail_on_severity",
            Rule::MaxMajorBehind => "max_major_behind",
            Rule::DeniedPackage => "denied_packages",
            Rule::MinimumVersion => "minimum_versions",
            Rule::License => "allowed_licenses",
        }
    }
}

/// Why a dependency's license tripped [`Policy::allowed_licenses`].
///
/// The three states earn distinct messages and distinct levels, which
/// `declared: Option<String>` alone cannot express: it cannot tell an
/// unreadable license from a readable one that is simply not allowed.
///
/// `#[non_exhaustive]`: match with a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LicenseVerdict {
    /// No license reached the report: the registry gives none for this version, or was
    /// not asked. Never "unlicensed".
    Missing,
    /// The package comes from a git repository, so no registry declares its license.
    Git,
    /// A license was declared, but it is not an SPDX expression that can be read.
    Unparsed,
    /// The expression was read, and the allowlist does not cover it.
    Denied,
}

/// The rule-specific evidence behind a [`Finding`].
///
/// `#[non_exhaustive]`: match with a wildcard arm.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Detail {
    /// A CVSS base score at or above the threshold.
    Cvss {
        /// The highest score found on the dependency.
        score: f64,
        /// The configured threshold.
        threshold: f64,
        /// The advisories at or above it.
        advisories: Vec<String>,
    },
    /// A severity band at or above the threshold, with no scorable vector.
    Severity {
        /// The highest band found on the dependency.
        band: Severity,
        /// The configured threshold band.
        threshold: Severity,
        /// The advisories at or above it.
        advisories: Vec<String>,
    },
    /// A dependency too many major versions behind.
    MajorBehind {
        /// How many majors behind it is.
        behind: u64,
        /// How many the policy allows.
        allowed: u64,
        /// The latest available version.
        latest: String,
    },
    /// The package is denied outright.
    Denied,
    /// The version is below a configured floor, or the floor itself is unparseable.
    MinimumVersion {
        /// The configured floor, verbatim.
        required: String,
    },
    /// A license outside the allowlist, or one that could not be measured.
    License {
        /// The license the registry declared, verbatim; `None` when none reached
        /// the report.
        declared: Option<String>,
        /// Which of the three license states this is.
        verdict: LicenseVerdict,
        /// The configured allowlist, echoed so the message names the alternative.
        allowed: Vec<String>,
    },
    /// Advisories carrying no rating at all, while a CVSS rule is in force.
    Unrated {
        /// How many are unrated.
        count: usize,
        /// Their IDs.
        advisories: Vec<String>,
        /// The highest score among the *rated* advisories on the same
        /// dependency, if any — context for how far off the gate might be.
        best_known: Option<f64>,
    },
}

/// One thing the policy has to say about one dependency.
///
/// `#[non_exhaustive]`: read the fields, don't construct it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Finding {
    /// Whether this fails the build.
    pub level: Level,
    /// The rule that produced it.
    pub rule: Rule,
    /// The manifest the dependency was declared in.
    pub manifest: PathBuf,
    /// The line that states the version, counted from one, where the file has one.
    pub line: Option<usize>,
    /// The manifest's ecosystem.
    pub ecosystem: Ecosystem,
    /// The dependency's name.
    pub package: String,
    /// The version in force, where one is known.
    pub current: Option<String>,
    /// The rule-specific evidence.
    pub detail: Detail,
    /// The configured explanation, where the rule carries one.
    pub reason: Option<String>,
}

impl Finding {
    /// A single line naming the rule, the dependency, and what tripped it.
    ///
    /// The line begins with [`Rule::token`], so grepping a CI log for a config
    /// key finds every failure that key caused.
    #[must_use]
    pub fn message(&self) -> String {
        let package = match &self.current {
            Some(version) => format!("{} {version}", self.package),
            None => self.package.clone(),
        };
        format!(
            "{:<18}{package} ({}): {}",
            self.rule.token(),
            self.manifest.display(),
            self.explanation()
        )
    }

    /// What tripped the rule, and the reason the policy gives for it, without naming the
    /// rule or the dependency.
    #[must_use]
    pub fn explanation(&self) -> String {
        let mut text = self.detail_text();
        if let Some(reason) = &self.reason {
            text.push_str(" — ");
            text.push_str(reason);
        }
        text
    }

    fn detail_text(&self) -> String {
        match &self.detail {
            Detail::Cvss {
                score,
                threshold,
                advisories,
            } => format!(
                "CVSS {score:.1} >= {threshold:.1}{}",
                render_ids(advisories)
            ),
            Detail::Severity {
                band,
                threshold,
                advisories,
            } => format!(
                "severity {} >= {}, no CVSS score{}",
                band.token(),
                threshold.token(),
                render_ids(advisories)
            ),
            Detail::MajorBehind {
                behind,
                allowed,
                latest,
            } => {
                let plural = if *behind == 1 { "" } else { "s" };
                format!("{behind} major version{plural} behind {latest} (allowed {allowed})")
            }
            Detail::Denied => "denied by policy".to_string(),
            Detail::MinimumVersion { required } => format!("below required {required}"),
            Detail::License {
                declared,
                verdict,
                allowed,
            } => match verdict {
                LicenseVerdict::Denied => format!(
                    "license `{}` is not in allowed_licenses ({})",
                    declared.as_deref().unwrap_or(""),
                    allowed.join(", ")
                ),
                LicenseVerdict::Unparsed => format!(
                    "license `{}` is not a recognised SPDX expression",
                    declared.as_deref().unwrap_or("")
                ),
                LicenseVerdict::Git => {
                    "comes from a git repository, so no registry declares its license".to_string()
                }
                LicenseVerdict::Missing => "no license is known for the version in use".to_string(),
            },
            Detail::Unrated {
                count, advisories, ..
            } => {
                let (noun, verb) = if *count == 1 {
                    ("advisory", "carries")
                } else {
                    ("advisories", "carry")
                };
                format!(
                    "{count} {noun} {verb} no CVSS score; `{}` is a lower bound{}",
                    self.rule.token(),
                    render_ids(advisories)
                )
            }
        }
    }
}

/// Apply `policy` to `report`.
///
/// Pure: no IO, no exit codes. Findings come back in manifest order, then
/// dependency order, then rule order, so the output is reproducible.
///
/// A rule whose data is missing is neither passed nor failed: it goes in
/// [`PolicyOutcome::unmeasured`].
#[must_use]
pub fn evaluate(report: &Report, policy: &Policy) -> PolicyOutcome {
    let mut outcome = PolicyOutcome::default();

    // A number beats a word, and the override is recorded rather
    // than applied in silence.
    if let (Some(score), Some(band)) = (policy.max_cvss, policy.fail_on_severity) {
        outcome.notes.push(format!(
            "both `max_cvss` and `fail_on_severity` are set; \
             using `max_cvss = {score:.1}` and ignoring `fail_on_severity = \"{}\"`",
            band.label()
        ));
    }
    // One gate, two spellings. `Severity::min_score` is what keeps the band table
    // defined in exactly one place.
    let threshold_score = policy
        .max_cvss
        .or_else(|| policy.fail_on_severity.map(|band| band.min_score()));
    let threshold_band = policy
        .fail_on_severity
        .or_else(|| policy.max_cvss.map(Severity::from_score));
    let cvss_rule = if policy.max_cvss.is_some() {
        Rule::MaxCvss
    } else {
        Rule::FailOnSeverity
    };

    // How many packages the license rule applies to, and whether *any* carried license
    // data, for the note below: a configured allowlist with nothing to measure needs
    // explaining once, not a wall of unexplained warnings.
    let mut licensable = 0;
    let mut any_license = false;

    let mut unmeasured = Vec::new();
    for manifest in &report.manifests {
        let ecosystem = manifest.ecosystem;
        for result in &manifest.results {
            outcome.evaluated += 1;
            let name = result.item.name.as_str();
            let current = current_version(result);
            let line = result
                .item
                .has_position()
                .then(|| result.item.version_line + 1);
            let mut push = |level: Level, rule: Rule, detail: Detail, reason: Option<String>| {
                outcome.findings.push(Finding {
                    level,
                    rule,
                    manifest: manifest.path.clone(),
                    line,
                    ecosystem,
                    package: name.to_string(),
                    current: current.clone(),
                    detail,
                    reason,
                });
            };

            // 1. Denied packages — regardless of source, version, or status.
            if policy
                .denied_packages
                .iter()
                .any(|entry| matches(entry.ecosystem, &entry.name, ecosystem, name))
            {
                push(Level::Violation, Rule::DeniedPackage, Detail::Denied, None);
            }

            // 2. Minimum versions — evaluated wherever a version is known, which
            //    includes a locked version under `DependencyStatus::Error`.
            for entry in &policy.minimum_versions {
                if !matches(entry.ecosystem, &entry.name, ecosystem, name) {
                    continue;
                }
                // Code in this repository has no published version to hold to a floor.
                if result.item.source == PackageSource::Local {
                    continue;
                }
                let below = current
                    .as_deref()
                    .and_then(|version| is_below(version, &entry.min_version, ecosystem));
                let Some(below) = below else {
                    unmeasured.push(Unmeasured {
                        rule: Rule::MinimumVersion,
                        manifest: manifest.path.clone(),
                        ecosystem,
                        line,
                        package: name.to_owned(),
                        why: no_floor(current.as_deref(), &entry.min_version),
                    });
                    continue;
                };
                if below {
                    push(
                        Level::Violation,
                        Rule::MinimumVersion,
                        Detail::MinimumVersion {
                            required: entry.min_version.clone(),
                        },
                        entry.reason.clone(),
                    );
                }
            }

            // 3. Major versions behind — needs both ends measurable. A package only a
            //    lockfile names is not the project's to upgrade.
            if policy.max_major_behind.is_some()
                && result.item.is_checkable()
                && result.item.source != PackageSource::Locked
            {
                let known = |raw: Option<&str>| {
                    raw.is_some_and(|raw| parse_version(raw, ecosystem).is_some())
                };
                if !known(result.latest_available.as_deref()) || !known(current.as_deref()) {
                    unmeasured.push(Unmeasured {
                        rule: Rule::MaxMajorBehind,
                        manifest: manifest.path.clone(),
                        ecosystem,
                        line,
                        package: name.to_owned(),
                        why: "`max_major_behind`: the version in use or the newest one is unknown"
                            .to_owned(),
                    });
                }
            }
            if let Some(allowed) = policy.max_major_behind
                && let Some(latest_raw) = result.latest_available.as_deref()
                && let Some(latest) = parse_version(latest_raw, ecosystem)
                && let Some(version) = current
                    .as_deref()
                    .and_then(|raw| parse_version(raw, ecosystem))
            {
                let in_major = result
                    .latest_in_major
                    .as_deref()
                    .and_then(|raw| parse_version(raw, ecosystem));
                let behind = major_distance(&version, &latest, in_major.as_ref());
                if behind > allowed {
                    push(
                        Level::Violation,
                        Rule::MaxMajorBehind,
                        Detail::MajorBehind {
                            behind,
                            allowed,
                            latest: latest_raw.to_string(),
                        },
                        None,
                    );
                }
            }

            // 4. License allowlist. Skipped entirely when no allowlist is
            //    configured — `unknown_licenses` included — so nobody who has not
            //    asked for license policy is told about licenses. Code in this
            //    repository is the project's own, and no registry licenses it.
            if !policy.allowed_licenses.is_empty() && result.item.source != PackageSource::Local {
                licensable += 1;
                any_license |= result.license.is_some();
                let git = result.item.source == PackageSource::Git;
                if let Some((level, detail)) = judge_license(policy, result.license.as_deref(), git)
                {
                    push(level, Rule::License, detail, None);
                }
            }

            // 5/6. CVSS gate, then the unrated advisories it could not see.
            let Some(threshold_score) = threshold_score else {
                continue;
            };

            // A withdrawn advisory has been retracted by its publisher. The rest of the
            // codebase already knows this — the summary counts them, the HTML report
            // flags them — and only the gate that fails the build was blind to it.
            let live: Vec<Advisory> = result
                .advisories
                .iter()
                .filter(|a| !a.is_withdrawn() && a.category.is_vulnerable())
                .cloned()
                .collect();

            if live.is_empty() {
                // `advisories` is enrichment; `current_vulnerabilities` is the finding.
                // Treating an empty enrichment as "nothing to gate on" let a dependency
                // that is *known vulnerable* — but whose enrichment failed, or was never
                // requested — pass every severity gate in silence. That is the package
                // the gate exists to catch. It has no score, so it is unrated, and the
                // `unrated_advisories` knob decides, exactly as for a scored-but-unrated
                // advisory.
                //
                // A finding whose enriched record says it was withdrawn is not unrated,
                // it is retracted: counting it here let a withdrawn advisory fail the
                // build under `unrated_advisories = "fail"` through the back door.
                let withdrawn: Vec<&Advisory> = result
                    .advisories
                    .iter()
                    .filter(|a| a.is_withdrawn())
                    .collect();
                let unrated: Vec<String> = result
                    .current_vulnerabilities
                    .iter()
                    .filter(|id| {
                        !withdrawn
                            .iter()
                            .any(|a| a.id == **id || a.aliases.iter().any(|alias| alias == *id))
                    })
                    .cloned()
                    .collect();
                if unrated.is_empty() {
                    continue;
                }
                let level = match policy.unrated_advisories {
                    UnratedPolicy::Ignore => continue,
                    UnratedPolicy::Warn => Level::Warning,
                    UnratedPolicy::Fail => Level::Violation,
                };
                push(
                    level,
                    cvss_rule,
                    Detail::Unrated {
                        count: unrated.len(),
                        advisories: unrated,
                        best_known: None,
                    },
                    None,
                );
                continue;
            }

            let mut violated = false;
            if let Some(score) = Advisory::max_cvss(&live)
                && score >= threshold_score
            {
                violated = true;
                push(
                    Level::Violation,
                    cvss_rule,
                    Detail::Cvss {
                        score,
                        threshold: threshold_score,
                        advisories: over_score(&live, threshold_score),
                    },
                    None,
                );
            } else if let (Some(band), Some(threshold_band)) =
                (Advisory::max_severity(&live), threshold_band)
                && band >= threshold_band
            {
                // A published band with no scorable vector. Reported as a band
                // comparison so a conservative result is never read as a score.
                violated = true;
                push(
                    Level::Violation,
                    cvss_rule,
                    Detail::Severity {
                        band,
                        threshold: threshold_band,
                        advisories: over_band(&live, threshold_band),
                    },
                    None,
                );
            }

            let unrated = unrated_ids(&live);
            if violated || unrated.is_empty() {
                continue;
            }
            let level = match policy.unrated_advisories {
                UnratedPolicy::Ignore => continue,
                UnratedPolicy::Warn => Level::Warning,
                UnratedPolicy::Fail => Level::Violation,
            };
            push(
                level,
                cvss_rule,
                Detail::Unrated {
                    count: unrated.len(),
                    advisories: unrated,
                    best_known: Advisory::max_cvss(&live),
                },
                None,
            );
        }
    }

    // What a lockfile installs without anything declaring it. Its rows above are only the
    // packages worth one.
    for manifest in &report.manifests {
        for package in &manifest.installed {
            let (name, version) = (&package.name, &package.version);
            let named =
                |entry_eco, entry: &str| matches(entry_eco, entry, manifest.ecosystem, name);
            let mut found = Vec::new();
            if policy
                .denied_packages
                .iter()
                .any(|e| named(e.ecosystem, &e.name))
            {
                found.push((Level::Violation, Rule::DeniedPackage, Detail::Denied, None));
            }
            for entry in &policy.minimum_versions {
                if !named(entry.ecosystem, &entry.name) {
                    continue;
                }
                let below = version
                    .as_deref()
                    .and_then(|v| is_below(v, &entry.min_version, manifest.ecosystem));
                match below {
                    Some(false) => {}
                    Some(true) => found.push((
                        Level::Violation,
                        Rule::MinimumVersion,
                        Detail::MinimumVersion {
                            required: entry.min_version.clone(),
                        },
                        entry.reason.clone(),
                    )),
                    None => unmeasured.push(Unmeasured {
                        rule: Rule::MinimumVersion,
                        manifest: manifest.path.clone(),
                        ecosystem: manifest.ecosystem,
                        line: None,
                        package: name.clone(),
                        why: no_floor(version.as_deref(), &entry.min_version),
                    }),
                }
            }
            if !policy.allowed_licenses.is_empty() && !package.is_from_directory() {
                licensable += 1;
                any_license |= package.license.is_some();
                let license = package.license.as_deref();
                if let Some((level, detail)) = judge_license(policy, license, package.is_from_git())
                {
                    found.push((level, Rule::License, detail, None));
                }
            }
            for (level, rule, detail, reason) in found {
                // The detail too: one version from two sources may be licensed twice over.
                // A manifest states no version for a git dependency.
                let reported = outcome.findings.iter().any(|f| {
                    f.rule == rule
                        && f.ecosystem == manifest.ecosystem
                        && matches(None, &f.package, f.ecosystem, name)
                        && (f.current == *version || f.current.is_none())
                        && f.detail == detail
                });
                if !reported {
                    outcome.findings.push(Finding {
                        level,
                        rule,
                        manifest: manifest.path.clone(),
                        line: None,
                        ecosystem: manifest.ecosystem,
                        package: name.clone(),
                        current: version.clone(),
                        detail,
                        reason,
                    });
                }
            }
        }
    }
    outcome.unmeasured = unmeasured;

    // An allowlist with no license data behind it still emits its findings — a
    // `fail` setting has to fail — but the reason for all of them is one thing,
    // said once.
    if licensable > 0 && !any_license {
        outcome.notes.push(
            "`allowed_licenses` is set but no dependency carried license data: no \
             registry that was asked gave any, so every dependency is judged by \
             `unknown_licenses`"
                .to_string(),
        );
    }

    outcome
}

/// What the license rule says about one package, or `None` when it has nothing to say.
///
/// A license that was read and is not allowed always fails; one that could not be read is
/// governed by [`Policy::unknown_licenses`], which never silently passes it.
fn judge_license(policy: &Policy, declared: Option<&str>, git: bool) -> Option<(Level, Detail)> {
    let verdict = match declared {
        None if git => LicenseVerdict::Git,
        None => LicenseVerdict::Missing,
        Some(declared) => match spdx::evaluate(declared, &policy.allowed_licenses) {
            spdx::Verdict::Allowed => return None,
            spdx::Verdict::Denied => LicenseVerdict::Denied,
            spdx::Verdict::Unparsed => LicenseVerdict::Unparsed,
        },
    };
    let level = match (verdict, policy.unknown_licenses) {
        (LicenseVerdict::Denied, _) | (_, UnknownLicensePolicy::Fail) => Level::Violation,
        (_, UnknownLicensePolicy::Warn) => Level::Warning,
        (_, UnknownLicensePolicy::Ignore) => return None,
    };
    let detail = Detail::License {
        declared: declared.map(str::to_owned),
        verdict,
        allowed: policy.allowed_licenses.clone(),
    };
    Some((level, detail))
}

/// The version actually in force: the locked version, else the best version the
/// declared constraint allows.
///
/// Copied verbatim from the checker's own notion of "current", so a policy gate
/// can never disagree with the status column printed beside it.
fn current_version(result: &CheckResult) -> Option<String> {
    result
        .item
        .locked_version
        .clone()
        .or_else(|| result.latest_compatible.clone())
}

/// Parse a version string in `ecosystem`'s own spelling into a semver version.
fn parse_version(raw: &str, ecosystem: Ecosystem) -> Option<semver::Version> {
    let normalized = match ecosystem {
        Ecosystem::Python => return python::numbers(raw),
        Ecosystem::CSharp => nuget::nuget_to_semver(raw)?,
        Ecosystem::Jvm => maven::maven_to_semver(raw)?,
        _ => normalize_version(raw),
    };
    semver::Version::parse(&normalized).ok()
}

/// How many breaking releases separate `current` from `latest`.
///
/// Under `0.x` the **minor** is the breaking axis — which is how the version checker
/// already classifies compatibility — so `0.1 -> 0.9` is eight breaking releases behind,
/// not zero. Counting it as zero would make the gate blind to exactly the churn it
/// exists to catch.
///
/// Crossing out of `0.x` counts the `0.x` breaking releases skipped on the way out —
/// read from `in_major`, the newest published release on `current`'s major — plus one
/// for the crossing and one for each major past `1.0`. With `0.9.x` the last `0.x`
/// release, `0.1 -> 1.0` is nine and `0.1 -> 3.0` is eleven, so the distance never
/// shrinks as upstream moves on: `0.1 -> 1.0` is at least the `0.1 -> 0.9` before it.
///
/// Without `in_major` (no version in use was established, or nothing on its major is
/// published any more) the skipped `0.x` releases cannot be counted, and the crossing
/// counts the majors past `0` alone — a lower bound, never an overcount.
fn major_distance(
    current: &semver::Version,
    latest: &semver::Version,
    in_major: Option<&semver::Version>,
) -> u64 {
    match (current.major, latest.major) {
        // Both on the 0.x line: the minor is the breaking axis.
        (0, 0) => latest.minor.saturating_sub(current.minor),
        // Leaving 0.x: the 0.x minors skipped, the crossing, and each major past 1.0.
        (0, to) => {
            let skipped = in_major
                .filter(|last| last.major == 0)
                .map_or(0, |last| last.minor.saturating_sub(current.minor));
            skipped.saturating_add(to)
        }
        // Both past 1.0: the major is the breaking axis.
        (from, to) => to.saturating_sub(from),
    }
}

/// Whether `version` is older than `floor`, or `None` when they cannot be compared.
fn is_below(version: &str, floor: &str, ecosystem: Ecosystem) -> Option<bool> {
    if let Some(order) = compare_versions(ecosystem, version, floor) {
        return Some(order == Ordering::Less);
    }
    Some(parse_version(version, ecosystem)? < parse_version(floor, ecosystem)?)
}

fn no_floor(version: Option<&str>, floor: &str) -> String {
    match version {
        Some(version) => format!("`minimum_versions`: cannot compare {version} with {floor}"),
        None => format!("`minimum_versions`: its version is unknown, so not known to be {floor}"),
    }
}

/// Whether a rule entry names this package: the name ASCII case-insensitively, a Python
/// one however it is punctuated,
/// and the ecosystem only when the entry scopes itself to one.
fn matches(
    entry_eco: Option<Ecosystem>,
    entry_name: &str,
    ecosystem: Ecosystem,
    name: &str,
) -> bool {
    entry_eco.is_none_or(|eco| eco == ecosystem)
        && match ecosystem {
            Ecosystem::Python => python_name(entry_name) == python_name(name),
            _ => entry_name.eq_ignore_ascii_case(name),
        }
}

/// IDs of the advisories scoring at or above `threshold`.
fn over_score(advisories: &[Advisory], threshold: f64) -> Vec<String> {
    advisories
        .iter()
        .filter(|a| a.severity.score.is_some_and(|s| s >= threshold))
        .map(|a| a.id.clone())
        .collect()
}

/// IDs of the advisories banded at or above `threshold`.
fn over_band(advisories: &[Advisory], threshold: Severity) -> Vec<String> {
    advisories
        .iter()
        .filter(|a| a.severity.band.is_some_and(|b| b >= threshold))
        .map(|a| a.id.clone())
        .collect()
}

/// IDs of the advisories carrying no usable rating at all.
fn unrated_ids(advisories: &[Advisory]) -> Vec<String> {
    advisories
        .iter()
        .filter(|a| a.severity.is_unrated())
        .map(|a| a.id.clone())
        .collect()
}

/// ` [A, B]`, or nothing when there is nothing to name.
fn render_ids(ids: &[String]) -> String {
    if ids.is_empty() {
        String::new()
    } else {
        format!(" [{}]", ids.join(", "))
    }
}

/// Map a configured ecosystem word onto an [`Ecosystem`], case-insensitively.
///
/// The core enum spells its variants `Rust`/`CSharp`; configuration is written
/// the way the ecosystems name themselves, and each accepts the aliases people
/// actually type. An unknown word is an error rather than a guess.
fn parse_ecosystem(raw: &str) -> Option<Ecosystem> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rust" | "cargo" | "crates.io" | "crates" => Some(Ecosystem::Rust),
        "go" | "golang" => Some(Ecosystem::Go),
        "npm" | "node" | "js" | "javascript" => Some(Ecosystem::Npm),
        "python" | "pypi" | "pip" => Some(Ecosystem::Python),
        "php" | "composer" | "packagist" => Some(Ecosystem::Php),
        "dart" | "pub" | "flutter" => Some(Ecosystem::Dart),
        "csharp" | "c#" | "dotnet" | "nuget" => Some(Ecosystem::CSharp),
        "elixir" | "hex" | "mix" => Some(Ecosystem::Elixir),
        "jvm" | "maven" | "kotlin" | "java" => Some(Ecosystem::Jvm),
        "swift" | "swiftpm" | "spm" => Some(Ecosystem::Swift),
        _ => None,
    }
}

/// Deserialize [`Policy::fail_on_severity`] from a band name.
fn de_severity<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Severity>, D::Error> {
    let Some(raw) = Option::<String>::deserialize(de)? else {
        return Ok(None);
    };
    Severity::parse(&raw).map(Some).ok_or_else(|| {
        D::Error::custom(format!(
            "unknown severity `{raw}`; expected one of: {SEVERITY_TOKENS}"
        ))
    })
}

/// Serialize [`Policy::fail_on_severity`] back to its band name.
fn ser_severity<S: Serializer>(value: &Option<Severity>, ser: S) -> Result<S::Ok, S::Error> {
    match value {
        Some(band) => ser.serialize_some(band.label()),
        None => ser.serialize_none(),
    }
}

/// `serde` glue for an optional ecosystem written the way people spell it.
mod eco_opt {
    use dependable_core::Ecosystem;
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    use super::{ECOSYSTEM_TOKENS, parse_ecosystem};

    pub(super) fn serialize<S: Serializer>(
        value: &Option<Ecosystem>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            // `display_name` lower-cased, so `C#` round-trips through the alias
            // table without matching on a `#[non_exhaustive]` enum here.
            Some(eco) => ser.serialize_some(&eco.display_name().to_ascii_lowercase()),
            None => ser.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<Ecosystem>, D::Error> {
        let Some(raw) = Option::<String>::deserialize(de)? else {
            return Ok(None);
        };
        parse_ecosystem(&raw).map(Some).ok_or_else(|| {
            D::Error::custom(format!(
                "unknown ecosystem `{raw}`; expected one of: {ECOSYSTEM_TOKENS}"
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use dependable_core::result::{Advisory, AdvisorySeverity};
    use dependable_core::{DependencyStatus, Item, ManifestKind, parse};
    use dependable_fetch::InstalledPackage;

    use super::*;
    use crate::report::model::ManifestResults;

    /// The full `[policy]` block from the product spec, without the table header
    /// so it deserializes straight into [`Policy`].
    const FULL: &str = r#"
max_cvss = 7.0
fail_on_severity = "high"
max_major_behind = 2
unrated_advisories = "warn"
allowed_licenses = ["MIT", "Apache-2.0"]
unknown_licenses = "warn"
denied_packages = [
  { ecosystem = "npm", name = "left-pad" },
  { name = "openssl-src" },
]

[[minimum_versions]]
ecosystem = "rust"
name = "openssl"
min_version = "0.10.64"
reason = "CVE-2023-xxxx fix"
"#;

    fn policy(toml: &str) -> Policy {
        toml_edit::de::from_str(toml).expect("a valid policy block")
    }

    fn policy_error(toml: &str) -> String {
        toml_edit::de::from_str::<Policy>(toml)
            .expect_err("an invalid policy block")
            .to_string()
    }

    /// `Item` is `#[non_exhaustive]` with no constructor, so a real one is
    /// obtained the only way another crate can: by parsing a manifest. That keeps
    /// the fixture honest — it is the same `Item` the checker emits.
    fn item(spec: &str) -> Item {
        let manifest = format!("[dependencies]\n{spec}\n");
        parse(ManifestKind::CargoToml, &manifest)
            .expect("parse the fixture manifest")
            .items
            .into_iter()
            .next()
            .expect("one dependency")
    }

    fn checked(spec: &str) -> CheckResult {
        CheckResult::new(item(spec), DependencyStatus::UpToDate)
    }

    fn locked(spec: &str, version: &str) -> CheckResult {
        let mut result = checked(spec);
        result.item.locked_version = Some(version.to_string());
        result
    }

    fn scored(id: &str, score: f64) -> Advisory {
        Advisory::new(id).with_severity(AdvisorySeverity::from_score(score))
    }

    /// `withdrawn` is a plain field with no builder; this keeps the fixtures readable.
    fn withdrawn(mut advisory: Advisory) -> Advisory {
        advisory.withdrawn = Some("2024-01-01T00:00:00Z".to_owned());
        advisory
    }

    fn banded(id: &str, label: &str) -> Advisory {
        Advisory::new(id).with_severity(AdvisorySeverity::from_label(label))
    }

    fn rust(results: Vec<CheckResult>) -> Report {
        manifest(Ecosystem::Rust, "Cargo.toml", results)
    }

    fn manifest(ecosystem: Ecosystem, path: &str, results: Vec<CheckResult>) -> Report {
        let mut report = Report::new(PathBuf::from("/proj"));
        report.push(ManifestResults::new(
            PathBuf::from(path),
            ecosystem,
            results,
        ));
        report
    }

    fn messages(outcome: &PolicyOutcome) -> Vec<String> {
        outcome.findings.iter().map(Finding::message).collect()
    }

    // --- schema -----------------------------------------------------------

    #[test]
    fn a_full_policy_block_round_trips() {
        let parsed = policy(FULL);

        assert_eq!(parsed.max_cvss, Some(7.0));
        assert_eq!(parsed.fail_on_severity, Some(Severity::High));
        assert_eq!(parsed.max_major_behind, Some(2));
        assert_eq!(parsed.unrated_advisories, UnratedPolicy::Warn);
        assert_eq!(parsed.allowed_licenses, vec!["MIT", "Apache-2.0"]);
        assert_eq!(parsed.unknown_licenses, UnknownLicensePolicy::Warn);
        assert_eq!(
            parsed.denied_packages,
            vec![
                PackageRef::new("left-pad").in_ecosystem(Ecosystem::Npm),
                PackageRef::new("openssl-src"),
            ]
        );
        assert_eq!(
            parsed.minimum_versions,
            vec![
                MinimumVersion::new("openssl", "0.10.64")
                    .in_ecosystem(Ecosystem::Rust)
                    .because("CVE-2023-xxxx fix"),
            ]
        );

        // Serializing and re-reading must land on the same policy, or a config
        // written back out would quietly mean something else.
        let rendered = toml_edit::ser::to_string(&parsed).expect("serialize the policy");
        assert_eq!(policy(&rendered), parsed);
    }

    #[test]
    fn a_mistyped_key_is_an_error_not_a_disabled_gate() {
        // The whole point: `max_cvvs` must never be read as "no CVSS rule".
        let error = policy_error("max_cvvs = 7.0\n");
        assert!(error.contains("max_cvvs"), "{error}");
    }

    #[test]
    fn an_unknown_nested_key_is_also_an_error() {
        let error = policy_error("denied_packages = [{ name = \"x\", nope = 1 }]\n");
        assert!(error.contains("nope"), "{error}");
    }

    #[test]
    fn the_github_moderate_alias_is_medium() {
        assert_eq!(
            policy("fail_on_severity = \"MODERATE\"\n").fail_on_severity,
            Some(Severity::Medium)
        );
    }

    #[test]
    fn an_unknown_severity_names_the_accepted_values() {
        let error = policy_error("fail_on_severity = \"nope\"\n");
        assert!(error.contains("nope"), "{error}");
        for band in ["none", "low", "medium", "high", "critical"] {
            assert!(error.contains(band), "expected `{band}` in: {error}");
        }
    }

    #[test]
    fn ecosystem_words_resolve_the_way_people_spell_them() {
        let cases = [
            ("npm", Ecosystem::Npm),
            ("CRATES.IO", Ecosystem::Rust),
            ("c#", Ecosystem::CSharp),
            ("golang", Ecosystem::Go),
            ("pypi", Ecosystem::Python),
            ("packagist", Ecosystem::Php),
            ("flutter", Ecosystem::Dart),
            ("mix", Ecosystem::Elixir),
            ("kotlin", Ecosystem::Jvm),
            ("Maven", Ecosystem::Jvm),
            ("swift", Ecosystem::Swift),
            ("SwiftPM", Ecosystem::Swift),
        ];
        for (word, expected) in cases {
            let parsed = policy(&format!(
                "denied_packages = [{{ ecosystem = \"{word}\", name = \"x\" }}]\n"
            ));
            assert_eq!(
                parsed.denied_packages[0].ecosystem,
                Some(expected),
                "{word}"
            );
        }
    }

    #[test]
    fn csharp_round_trips_through_the_alias_table() {
        // `display_name()` is "C#", which is only a valid config word because the
        // alias table accepts it back.
        let parsed = policy("denied_packages = [{ ecosystem = \"csharp\", name = \"x\" }]\n");
        let rendered = toml_edit::ser::to_string(&parsed).expect("serialize");
        assert!(rendered.contains("c#"), "{rendered}");
        assert_eq!(policy(&rendered), parsed);
    }

    #[test]
    fn an_unknown_ecosystem_names_the_accepted_values() {
        let error = policy_error("denied_packages = [{ ecosystem = \"cobol\", name = \"x\" }]\n");
        assert!(error.contains("cobol"), "{error}");
        for ecosystem in Ecosystem::ALL {
            let name = ecosystem.display_name().to_ascii_lowercase();
            assert!(error.contains(&name), "expected `{name}` in: {error}");
        }
    }

    #[test]
    fn the_default_policy_is_empty_and_gates_nothing() {
        let default = Policy::default();
        assert!(!default.is_active());
        assert!(!default.requires_cvss());
        // An all-skipped policy must serialize to nothing, so embedding it in the
        // CLI's serialized defaults contributes no keys for `deny_unknown_fields`
        // to trip over.
        let rendered = toml_edit::ser::to_string(&default).expect("serialize");
        assert!(rendered.trim().is_empty(), "{rendered:?}");

        let mut result = locked("time = \"0.2\"", "0.2.7");
        result.advisories = vec![scored("RUSTSEC-2020-0071", 9.8)];
        let outcome = evaluate(&rust(vec![result]), &default);
        assert!(outcome.findings.is_empty());
        assert_eq!(outcome.evaluated, 1);
    }

    #[test]
    fn a_cvss_rule_is_what_requires_scanning() {
        assert!(policy("max_cvss = 7.0\n").requires_cvss());
        assert!(policy("fail_on_severity = \"high\"\n").requires_cvss());
        assert!(!policy("max_major_behind = 1\n").requires_cvss());
        assert!(policy("max_major_behind = 1\n").is_active());
    }

    // --- D5: a number beats a word ---------------------------------------

    #[test]
    fn a_numeric_threshold_beats_a_named_band_and_the_override_is_recorded() {
        let mut result = locked("serde = \"1\"", "1.0.0");
        result.advisories = vec![scored("RUSTSEC-2024-0001", 8.0)];
        let policy = policy("max_cvss = 7.0\nfail_on_severity = \"critical\"\n");

        let outcome = evaluate(&rust(vec![result]), &policy);

        // `critical` alone would have let 8.0 through; the number won.
        assert_eq!(outcome.violation_count(), 1);
        assert_eq!(outcome.findings[0].rule, Rule::MaxCvss);
        assert_eq!(outcome.notes.len(), 1);
        assert!(
            outcome.notes[0].contains("max_cvss = 7.0"),
            "{:?}",
            outcome.notes
        );
        assert!(
            outcome.notes[0].contains("fail_on_severity"),
            "{:?}",
            outcome.notes
        );
    }

    #[test]
    fn a_named_band_reuses_the_shared_band_table() {
        // `high` must mean exactly `Severity::High.min_score()` — 7.0 — with no
        // second copy of the band boundaries living here.
        let policy = policy("fail_on_severity = \"high\"\n");
        let at = {
            let mut r = locked("a = \"1\"", "1.0.0");
            r.advisories = vec![scored("A", 7.0)];
            r
        };
        let below = {
            let mut r = locked("b = \"1\"", "1.0.0");
            r.advisories = vec![scored("B", 6.9)];
            r
        };

        let outcome = evaluate(&rust(vec![at, below]), &policy);

        assert_eq!(outcome.violation_count(), 1);
        assert_eq!(outcome.findings[0].package, "a");
        assert_eq!(outcome.findings[0].rule, Rule::FailOnSeverity);
        assert!(outcome.notes.is_empty());
    }

    // --- CVSS ------------------------------------------------------------

    #[test]
    fn the_highest_score_across_advisories_is_the_one_compared() {
        let mut result = locked("time = \"0.2\"", "0.2.7");
        result.advisories = vec![scored("LOW", 3.1), scored("HIGH", 9.8), scored("MID", 5.0)];

        let outcome = evaluate(&rust(vec![result]), &policy("max_cvss = 7.0\n"));

        assert_eq!(outcome.violation_count(), 1);
        let Detail::Cvss {
            score, advisories, ..
        } = &outcome.findings[0].detail
        else {
            panic!(
                "expected a CVSS detail, got {:?}",
                outcome.findings[0].detail
            );
        };
        assert_eq!(*score, 9.8);
        assert_eq!(advisories, &["HIGH".to_string()]);
        assert_eq!(
            messages(&outcome)[0],
            "max_cvss          time 0.2.7 (Cargo.toml): CVSS 9.8 >= 7.0 [HIGH]"
        );
    }

    #[test]
    fn a_score_below_the_threshold_passes() {
        let mut result = locked("time = \"0.2\"", "0.2.7");
        result.advisories = vec![scored("A", 6.9)];

        let outcome = evaluate(&rust(vec![result]), &policy("max_cvss = 7.0\n"));

        assert!(!outcome.has_violations(), "{:?}", messages(&outcome));
    }

    #[test]
    fn a_band_only_advisory_trips_the_band_comparison_and_says_so() {
        // A published band with no scorable vector must not slip past a numeric
        // gate — and the message must not read as though a score was compared.
        let mut result = locked("time = \"0.2\"", "0.2.7");
        result.advisories = vec![banded("RUSTSEC-2020-0071", "high")];

        let outcome = evaluate(&rust(vec![result]), &policy("max_cvss = 7.0\n"));

        assert_eq!(outcome.violation_count(), 1);
        assert!(matches!(
            outcome.findings[0].detail,
            Detail::Severity {
                band: Severity::High,
                threshold: Severity::High,
                ..
            }
        ));
        assert_eq!(
            messages(&outcome)[0],
            "max_cvss          time 0.2.7 (Cargo.toml): severity HIGH >= HIGH, \
             no CVSS score [RUSTSEC-2020-0071]"
        );
    }

    // --- unrated advisories ----------------------------------------------

    #[test]
    fn unrated_advisories_fail_by_default() {
        let mut result = locked("time = \"0.2\"", "0.2.7");
        result.advisories = vec![Advisory::new("RUSTSEC-2020-0071")];

        let outcome = evaluate(&rust(vec![result]), &policy("max_cvss = 7.0\n"));

        assert_eq!(outcome.violation_count(), 1);
        assert!(
            messages(&outcome)[0].contains("no CVSS score"),
            "{:?}",
            messages(&outcome)
        );
    }

    #[test]
    fn unrated_advisories_can_be_ignored_or_failed() {
        let build = || {
            let mut result = locked("time = \"0.2\"", "0.2.7");
            result.advisories = vec![Advisory::new("X")];
            rust(vec![result])
        };

        let ignored = evaluate(
            &build(),
            &policy("max_cvss = 7.0\nunrated_advisories = \"ignore\"\n"),
        );
        assert!(ignored.findings.is_empty());

        let failed = evaluate(
            &build(),
            &policy("max_cvss = 7.0\nunrated_advisories = \"fail\"\n"),
        );
        assert_eq!(failed.violation_count(), 1);
    }

    #[test]
    fn a_package_that_already_violates_is_not_also_reported_as_unrated() {
        let mut result = locked("time = \"0.2\"", "0.2.7");
        result.advisories = vec![scored("SCORED", 9.8), Advisory::new("UNRATED")];

        let outcome = evaluate(&rust(vec![result]), &policy("max_cvss = 7.0\n"));

        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].level, Level::Violation);
    }

    #[test]
    fn unrated_advisories_are_silent_when_no_cvss_rule_is_set() {
        let mut result = locked("time = \"0.2\"", "0.2.7");
        result.advisories = vec![Advisory::new("X")];

        let outcome = evaluate(&rust(vec![result]), &policy("max_major_behind = 5\n"));

        assert!(outcome.findings.is_empty());
    }

    // --- max_major_behind -------------------------------------------------

    #[test]
    fn major_distance_counts_breaking_releases_including_under_zero_dot_x() {
        let cases = [
            ("1.0.0", "3.0.0", 2),
            // Under 0.x the minor is the breaking axis: eight breaking releases,
            // not zero.
            ("0.1.0", "0.9.0", 8),
            ("0.9.0", "1.0.0", 1),
            ("2.0.0", "2.9.9", 0),
            ("4.0.0", "1.0.0", 0),
        ];
        for (current, latest, expected) in cases {
            let mut result = locked("clap = \"*\"", current);
            result.latest_available = Some(latest.to_string());
            let outcome = evaluate(&rust(vec![result]), &policy("max_major_behind = 0\n"));
            let behind = match outcome.findings.first().map(|f| &f.detail) {
                Some(Detail::MajorBehind { behind, .. }) => *behind,
                _ => 0,
            };
            assert_eq!(behind, expected, "{current} -> {latest}");
        }
    }

    #[test]
    fn the_allowance_is_inclusive() {
        let build = |allowed: u64| {
            let mut result = locked("clap = \"*\"", "2.34.0");
            result.latest_available = Some("4.5.4".to_string());
            let policy = policy(&format!("max_major_behind = {allowed}\n"));
            evaluate(&rust(vec![result]), &policy)
        };

        assert!(!build(2).has_violations(), "distance == allowed passes");
        let failed = build(1);
        assert_eq!(failed.violation_count(), 1);
        assert_eq!(
            messages(&failed)[0],
            "max_major_behind  clap 2.34.0 (Cargo.toml): 2 major versions behind 4.5.4 (allowed 1)"
        );
    }

    #[test]
    fn an_unmeasurable_dependency_is_skipped_not_failed() {
        // No `latest_available` (a path or git dependency, or a failed fetch) and
        // an unparseable version must both be silent: a missing measurement is
        // not a violation.
        let local = CheckResult::new(item("lp = { path = \"../lp\" }"), DependencyStatus::Local);
        let mut errored = CheckResult::new(
            item("broken = \"1\""),
            DependencyStatus::Error("boom".to_string()),
        );
        errored.latest_available = Some("4.0.0".to_string());
        let mut nonsense = locked("weird = \"*\"", "not-a-version");
        nonsense.latest_available = Some("4.0.0".to_string());

        let outcome = evaluate(
            &rust(vec![local, errored, nonsense]),
            &policy("max_major_behind = 0\n"),
        );

        assert!(outcome.findings.is_empty(), "{:?}", messages(&outcome));
        assert_eq!(outcome.evaluated, 3);
    }

    // --- denied_packages --------------------------------------------------

    #[test]
    fn denied_packages_match_by_name_case_insensitively() {
        let outcome = evaluate(
            &rust(vec![locked("Left-Pad = \"1\"", "1.0.0")]),
            &policy("denied_packages = [{ name = \"left-pad\" }]\n"),
        );

        assert_eq!(outcome.violation_count(), 1);
        assert_eq!(outcome.findings[0].rule, Rule::DeniedPackage);
        assert_eq!(
            messages(&outcome)[0],
            "denied_packages   Left-Pad 1.0.0 (Cargo.toml): denied by policy"
        );
    }

    #[test]
    fn an_ecosystem_scoped_deny_only_matches_that_ecosystem() {
        let entry = "denied_packages = [{ ecosystem = \"npm\", name = \"left-pad\" }]\n";

        let rust_run = evaluate(&rust(vec![checked("left-pad = \"1\"")]), &policy(entry));
        assert!(!rust_run.has_violations());

        let npm_run = evaluate(
            &manifest(
                Ecosystem::Npm,
                "package.json",
                vec![checked("left-pad = \"1\"")],
            ),
            &policy(entry),
        );
        assert_eq!(npm_run.violation_count(), 1);
        assert_eq!(
            messages(&npm_run)[0],
            "denied_packages   left-pad (package.json): denied by policy"
        );
    }

    #[test]
    fn a_path_dependency_is_still_denied() {
        // "Denied" means denied whatever the source — a vendored copy is exactly
        // how a banned package sneaks back in.
        let local = CheckResult::new(
            item("left-pad = { path = \"../left-pad\" }"),
            DependencyStatus::Local,
        );

        let outcome = evaluate(
            &rust(vec![local]),
            &policy("denied_packages = [{ name = \"left-pad\" }]\n"),
        );

        assert_eq!(outcome.violation_count(), 1);
    }

    // --- minimum_versions -------------------------------------------------

    #[test]
    fn a_version_below_the_floor_violates_and_the_reason_is_echoed() {
        let outcome = evaluate(
            &rust(vec![locked("openssl = \"0.10\"", "0.10.60")]),
            &policy(
                "[[minimum_versions]]\nname = \"openssl\"\nmin_version = \"0.10.64\"\n\
                 reason = \"CVE-2023-xxxx fix\"\n",
            ),
        );

        assert_eq!(outcome.violation_count(), 1);
        assert_eq!(
            messages(&outcome)[0],
            "minimum_versions  openssl 0.10.60 (Cargo.toml): below required 0.10.64 \
             — CVE-2023-xxxx fix"
        );
    }

    #[test]
    fn a_version_at_or_above_the_floor_passes() {
        let floor = "[[minimum_versions]]\nname = \"openssl\"\nmin_version = \"0.10.64\"\n";
        for version in ["0.10.64", "0.10.65", "0.11.0"] {
            let outcome = evaluate(
                &rust(vec![locked("openssl = \"0.10\"", version)]),
                &policy(floor),
            );
            assert!(!outcome.has_violations(), "{version}");
        }
    }

    #[test]
    fn the_locked_version_is_what_the_floor_is_measured_against() {
        // The locked version is what is actually built, so it — not the best the
        // constraint would allow — is what the gate must judge.
        let mut result = locked("openssl = \"0.10\"", "0.10.60");
        result.latest_compatible = Some("0.10.70".to_string());

        let outcome = evaluate(
            &rust(vec![result]),
            &policy("[[minimum_versions]]\nname = \"openssl\"\nmin_version = \"0.10.64\"\n"),
        );

        assert_eq!(outcome.violation_count(), 1);
    }

    #[test]
    fn a_floor_still_applies_when_the_registry_lookup_failed() {
        // A lockfile version is known even when the fetch errored, so the gate is
        // still enforceable — and a network blip must not disable it.
        let mut result = CheckResult::new(
            item("openssl = \"0.10\""),
            DependencyStatus::Error("offline".to_string()),
        );
        result.item.locked_version = Some("0.10.60".to_string());

        let outcome = evaluate(
            &rust(vec![result]),
            &policy("[[minimum_versions]]\nname = \"openssl\"\nmin_version = \"0.10.64\"\n"),
        );

        assert_eq!(outcome.violation_count(), 1);
    }

    #[test]
    fn a_floor_that_cannot_be_compared_is_not_met() {
        let outcome = evaluate(
            &rust(vec![locked("openssl = \"0.10\"", "0.10.60")]),
            &policy("[[minimum_versions]]\nname = \"openssl\"\nmin_version = \"latest\"\n"),
        );

        assert!(!outcome.has_violations());
        assert_eq!(outcome.unmeasured.len(), 1);
        assert_eq!(outcome.unmeasured[0].package, "openssl");
    }

    // --- shape ------------------------------------------------------------

    #[test]
    fn findings_follow_manifest_then_dependency_then_rule_order() {
        let mut report = Report::new(PathBuf::from("/proj"));
        report.push(ManifestResults::new(
            PathBuf::from("Cargo.toml"),
            Ecosystem::Rust,
            vec![
                locked("aaa = \"1\"", "1.0.0"),
                locked("bbb = \"1\"", "1.0.0"),
            ],
        ));
        report.push(ManifestResults::new(
            PathBuf::from("api/Cargo.toml"),
            Ecosystem::Rust,
            vec![locked("ccc = \"1\"", "1.0.0")],
        ));
        let policy = policy(
            "denied_packages = [{ name = \"aaa\" }, { name = \"bbb\" }, { name = \"ccc\" }]\n\
             [[minimum_versions]]\nname = \"aaa\"\nmin_version = \"2.0.0\"\n",
        );

        let outcome = evaluate(&report, &policy);

        let ordered: Vec<_> = outcome
            .findings
            .iter()
            .map(|f| (f.package.as_str(), f.rule))
            .collect();
        assert_eq!(
            ordered,
            [
                ("aaa", Rule::DeniedPackage),
                ("aaa", Rule::MinimumVersion),
                ("bbb", Rule::DeniedPackage),
                ("ccc", Rule::DeniedPackage),
            ]
        );
        assert_eq!(outcome.evaluated, 3);
        assert_eq!(outcome.violation_count(), 4);
        assert_eq!(outcome.warnings().count(), 0);
    }

    // --- license allowlist ------------------------------------------------

    /// A result carrying a declared license.
    fn licensed(spec: &str, license: &str) -> CheckResult {
        let mut result = checked(spec);
        result.license = Some(license.to_string());
        result
    }

    /// A policy allowing MIT and Apache-2.0 and nothing else.
    fn allowlist() -> Policy {
        Policy {
            allowed_licenses: vec!["MIT".to_string(), "Apache-2.0".to_string()],
            ..Policy::default()
        }
    }

    #[test]
    fn an_allowed_license_produces_nothing() {
        let report = rust(vec![licensed("serde = \"1\"", "MIT OR Apache-2.0")]);
        let outcome = evaluate(&report, &allowlist());
        assert!(outcome.findings.is_empty());
        assert!(outcome.notes.is_empty());
    }

    #[test]
    fn a_denied_license_is_a_violation_naming_the_alternatives() {
        let report = rust(vec![licensed("copyleft = \"1\"", "GPL-3.0")]);
        let outcome = evaluate(&report, &allowlist());

        assert_eq!(outcome.violation_count(), 1);
        assert_eq!(outcome.findings[0].rule, Rule::License);
        assert_eq!(
            messages(&outcome),
            vec![
                "allowed_licenses  copyleft (Cargo.toml): \
                 license `GPL-3.0` is not in allowed_licenses (MIT, Apache-2.0)"
            ]
        );
    }

    #[test]
    fn an_and_expression_cannot_be_escaped_by_one_allowed_branch() {
        // Taking this package means taking Unicode-DFS-2016 too.
        let report = rust(vec![licensed(
            "unicode-ident = \"1\"",
            "(MIT OR Apache-2.0) AND Unicode-DFS-2016",
        )]);
        assert_eq!(evaluate(&report, &allowlist()).violation_count(), 1);
    }

    #[test]
    fn free_text_is_reported_as_unreadable_rather_than_reinterpreted() {
        // PyPI's `info.license` is prose; "Apache 2.0" is not an SPDX identifier
        // and must not be quietly read as `Apache-2.0`.
        let report = rust(vec![licensed("requests = \"1\"", "Apache 2.0")]);
        let outcome = evaluate(&report, &allowlist());

        assert_eq!(outcome.violation_count(), 1);
        assert!(
            messages(&outcome)[0].contains("`Apache 2.0` is not a recognised SPDX expression"),
            "{:?}",
            messages(&outcome)
        );
    }

    #[test]
    fn a_missing_license_follows_the_unknown_licenses_knob() {
        let report = rust(vec![checked("serde = \"1\"")]);

        let mut warn = allowlist();
        warn.unknown_licenses = UnknownLicensePolicy::Warn;
        let outcome = evaluate(&report, &warn);
        assert_eq!(outcome.warnings().count(), 1);
        assert_eq!(outcome.violation_count(), 0);
        assert!(messages(&outcome)[0].contains("no license is known for the version in use"));

        let mut fail = allowlist();
        fail.unknown_licenses = UnknownLicensePolicy::Fail;
        assert_eq!(evaluate(&report, &fail).violation_count(), 1);

        let mut ignore = allowlist();
        ignore.unknown_licenses = UnknownLicensePolicy::Ignore;
        assert!(evaluate(&report, &ignore).findings.is_empty());
    }

    #[test]
    fn code_in_this_repository_needs_no_license() {
        let report = rust(vec![checked("app = { path = \"../app\" }")]);
        let outcome = evaluate(&report, &allowlist());
        assert!(outcome.findings.is_empty(), "{:?}", messages(&outcome));
        assert!(outcome.notes.is_empty(), "{:?}", outcome.notes);
    }

    #[test]
    fn one_version_from_two_sources_is_judged_for_each() {
        let mut denied = InstalledPackage::new("shared", Some("1.0.0".to_string()));
        denied.license = Some("GPL-3.0".to_string());
        let mut report = rust(Vec::new());
        report.manifests[0].installed = vec![
            InstalledPackage::new("shared", Some("1.0.0".to_string())),
            denied,
        ];
        let mut warn = allowlist();
        warn.unknown_licenses = UnknownLicensePolicy::Warn;

        let outcome = evaluate(&report, &warn);

        assert_eq!(outcome.warnings().count(), 1);
        assert_eq!(outcome.violation_count(), 1, "the warning must not hide it");
    }

    #[test]
    fn a_lockfile_directory_needs_no_license_and_an_archive_does() {
        let mut report = rust(Vec::new());
        report.manifests[0].installed = ["file:../a", "link:b", "file:../c-1.0.0.tgz"]
            .map(|source| {
                let mut package = InstalledPackage::new(source, None);
                package.source = Some(source.to_string());
                package
            })
            .into();

        let outcome = evaluate(&report, &allowlist());

        let judged: Vec<_> = outcome
            .findings
            .iter()
            .map(|f| f.package.as_str())
            .collect();
        assert_eq!(judged, ["file:../c-1.0.0.tgz"]);
    }

    #[test]
    fn a_package_its_lockfile_spells_another_way_is_reported_once() {
        let mut item = checked("placeholder = \"1\"");
        item.item.name = "Typing_Extensions".to_string();
        item.item.locked_version = Some("4.0.0".to_string());
        let mut manifest = ManifestResults::new(
            PathBuf::from("pyproject.toml"),
            Ecosystem::Python,
            vec![item],
        );
        manifest.installed = vec![InstalledPackage::new(
            "typing-extensions",
            Some("4.0.0".to_string()),
        )];
        let mut report = Report::new(PathBuf::from("/proj"));
        report.push(manifest);

        let outcome = evaluate(&report, &allowlist());

        assert_eq!(outcome.violation_count(), 1, "{:?}", messages(&outcome));
    }

    #[test]
    fn the_license_rule_is_inert_without_an_allowlist() {
        // The safety property: nobody who has not asked for license policy gets
        // license findings, whatever `unknown_licenses` says.
        let report = rust(vec![
            licensed("copyleft = \"1\"", "GPL-3.0"),
            checked("serde = \"1\""),
        ]);
        let policy = Policy {
            unknown_licenses: UnknownLicensePolicy::Fail,
            ..Policy::default()
        };
        let outcome = evaluate(&report, &policy);

        assert!(outcome.findings.is_empty());
        assert!(outcome.notes.is_empty());
        assert!(!policy.is_active(), "and the policy gates nothing at all");
    }

    #[test]
    fn an_allowlist_with_no_license_data_explains_itself_once() {
        let report = rust(vec![checked("serde = \"1\""), checked("time = \"1\"")]);
        let outcome = evaluate(&report, &allowlist());

        assert_eq!(outcome.violation_count(), 2, "one finding per dependency");
        assert_eq!(outcome.notes.len(), 1, "but one explanation");
        assert!(
            outcome.notes[0].contains("no dependency carried license data"),
            "{:?}",
            outcome.notes
        );
    }

    #[test]
    fn one_license_anywhere_is_enough_to_suppress_the_note() {
        let report = rust(vec![
            licensed("serde = \"1\"", "MIT"),
            checked("time = \"1\""),
        ]);
        let outcome = evaluate(&report, &allowlist());
        assert_eq!(outcome.violation_count(), 1);
        assert!(outcome.notes.is_empty());
    }

    #[test]
    fn an_allowlist_makes_a_policy_active_and_demands_collection() {
        assert!(allowlist().is_active());
        assert!(allowlist().requires_licenses());
        assert!(!Policy::default().requires_licenses());
    }

    #[test]
    fn every_rule_token_is_the_config_key_that_spells_it() {
        // A new rule cannot ship without a token that names a real config key —
        // the token is what makes a red build actionable.
        let keys = [
            (Rule::MaxCvss, "max_cvss"),
            (Rule::FailOnSeverity, "fail_on_severity"),
            (Rule::MaxMajorBehind, "max_major_behind"),
            (Rule::DeniedPackage, "denied_packages"),
            (Rule::MinimumVersion, "minimum_versions"),
            (Rule::License, "allowed_licenses"),
        ];
        for (rule, key) in keys {
            assert_eq!(rule.token(), key);
            assert!(
                FULL.contains(&format!("{key} =")) || FULL.contains(&format!("[[{key}]]")),
                "`{key}` is not a key of the documented policy block"
            );
        }
    }

    /// The gate's whole purpose is the package that is known vulnerable. Treating an
    /// empty *enrichment* list as "nothing to gate on" let exactly that package through:
    /// enrichment is opt-in and can fail, while `current_vulnerabilities` is the finding.
    #[test]
    fn a_known_vulnerable_dependency_without_enrichment_does_not_pass_silently() {
        let mut result = checked("openssl = \"0.10\"");
        result.status = DependencyStatus::Vulnerable;
        result.current_vulnerabilities = vec!["RUSTSEC-2020-0071".to_owned()];
        assert!(result.advisories.is_empty(), "enrichment did not run");

        // Under the default `warn`, it is reported rather than passing in silence.
        let warned = evaluate(&rust(vec![result.clone()]), &policy("max_cvss = 7.0\n"));
        assert!(
            warned
                .findings
                .iter()
                .any(|f| matches!(f.rule, Rule::MaxCvss | Rule::FailOnSeverity)),
            "no finding: {:?}",
            warned.findings
        );

        // Under `fail`, it fails the build.
        let failed = evaluate(
            &rust(vec![result]),
            &policy("max_cvss = 7.0\nunrated_advisories = \"fail\"\n"),
        );
        assert!(failed.has_violations());
    }

    /// A retracted advisory is not a finding. The summary and the HTML report both know
    /// this already; only the gate that fails the build did not.
    #[test]
    fn a_withdrawn_advisory_does_not_fail_the_build() {
        let mut result = checked("openssl = \"0.10\"");
        result.status = DependencyStatus::Vulnerable;
        result.current_vulnerabilities = vec!["RUSTSEC-2020-0071".to_owned()];
        result.advisories = vec![withdrawn(scored("RUSTSEC-2020-0071", 9.8))];

        // Under every `unrated_advisories` setting: once every enriched record is
        // withdrawn, the finding must not resurface as an unrated one.
        for knob in ["ignore", "warn", "fail"] {
            let outcome = evaluate(
                &rust(vec![result.clone()]),
                &policy(&format!(
                    "max_cvss = 7.0\nunrated_advisories = \"{knob}\"\n"
                )),
            );
            assert!(
                outcome.findings.is_empty(),
                "a withdrawn advisory produced a finding under `{knob}`: {:?}",
                outcome.findings
            );
        }

        // Withdrawn under an alias the scan reported it by: still retracted.
        let mut aliased = result.clone();
        aliased.current_vulnerabilities = vec!["GHSA-xxxx".to_owned()];
        let mut record = withdrawn(scored("RUSTSEC-2020-0071", 9.8));
        record.aliases = vec!["GHSA-xxxx".to_owned()];
        aliased.advisories = vec![record];
        let outcome = evaluate(
            &rust(vec![aliased]),
            &policy("max_cvss = 7.0\nunrated_advisories = \"fail\"\n"),
        );
        assert!(!outcome.has_violations(), "{:?}", outcome.findings);

        // A second finding with no record at all is still unrated, and still fails.
        let mut mixed = result;
        mixed
            .current_vulnerabilities
            .push("RUSTSEC-2099-0001".to_owned());
        let outcome = evaluate(
            &rust(vec![mixed]),
            &policy("max_cvss = 7.0\nunrated_advisories = \"fail\"\n"),
        );
        assert!(outcome.has_violations(), "{:?}", outcome.findings);
    }

    /// A live advisory alongside a withdrawn one still fails: filtering the retracted one
    /// must not disarm the gate.
    #[test]
    fn a_live_advisory_beside_a_withdrawn_one_still_fails() {
        let mut result = checked("openssl = \"0.10\"");
        result.status = DependencyStatus::Vulnerable;
        result.current_vulnerabilities = vec!["A".to_owned(), "B".to_owned()];
        result.advisories = vec![withdrawn(scored("A", 9.8)), scored("B", 8.1)];
        let outcome = evaluate(&rust(vec![result]), &policy("max_cvss = 7.0\n"));
        assert!(outcome.has_violations());
    }

    /// The measure is monotonic in the latest version, across the `0.x -> 1.0` crossing
    /// too (#150): under `0.x` the minor is the breaking axis, past `1.0` the major is,
    /// and leaving `0.x` counts the `0.x` releases skipped on the way out, so
    /// `0.1 -> 1.0` is never closer than the `0.1 -> 0.9` before it.
    #[test]
    fn major_distance_is_monotonic_across_the_zero_dot_x_crossing() {
        let v = |s: &str| semver::Version::parse(s).unwrap();
        let last_zero = v("0.9.3");
        let in_major = Some(&last_zero);
        // Upstream's history, oldest first, seen from a dependency stuck at 0.1.0.
        let upstream = [
            "0.1.0", "0.5.0", "0.9.0", "0.9.3", "1.0.0", "1.4.0", "3.0.0",
        ];
        let distances: Vec<u64> = upstream
            .iter()
            .map(|latest| {
                let latest = v(latest);
                // Before 1.0 ships, the newest 0.x release *is* the latest.
                let in_major = if latest.major == 0 {
                    Some(&latest)
                } else {
                    in_major
                };
                major_distance(&v("0.1.0"), &latest, in_major)
            })
            .collect();
        assert_eq!(distances, [0, 4, 8, 8, 9, 9, 11]);
        assert!(distances.windows(2).all(|w| w[0] <= w[1]), "{distances:?}");

        // Leaving from the last 0.x line skips nothing but the crossing itself.
        assert_eq!(major_distance(&v("0.9.0"), &v("1.0.0"), in_major), 1);
        // Without the published 0.x line, the skipped releases cannot be counted:
        // the majors past 0 are a lower bound.
        assert_eq!(major_distance(&v("0.1.0"), &v("1.0.0"), None), 1);
        assert_eq!(major_distance(&v("0.1.0"), &v("3.0.0"), None), 3);
        // Past 1.0 the major is the axis, and `in_major` changes nothing.
        let one = v("1.8.0");
        assert_eq!(major_distance(&v("1.0.0"), &v("3.0.0"), Some(&one)), 2);
        assert_eq!(major_distance(&v("4.0.0"), &v("1.0.0"), None), 0);
    }

    /// The gate reads the published `0.x` line from the result: the `0.1.0` that fails
    /// `max_major_behind = 2` against `0.9.0` keeps failing once upstream ships `1.0.0`.
    #[test]
    fn a_release_of_one_dot_zero_does_not_pass_a_failing_zero_dot_x_gate() {
        let gate = |latest: &str| {
            let mut result = locked("tokio = \"0.1\"", "0.1.0");
            result.latest_available = Some(latest.to_string());
            result.latest_in_major = Some("0.9.0".to_string());
            evaluate(&rust(vec![result]), &policy("max_major_behind = 2\n"))
        };
        for latest in ["0.9.0", "1.0.0"] {
            let outcome = gate(latest);
            assert_eq!(outcome.violation_count(), 1, "{latest}");
        }
        assert_eq!(
            messages(&gate("1.0.0"))[0],
            "max_major_behind  tokio 0.1.0 (Cargo.toml): 9 major versions behind 1.0.0 (allowed 2)"
        );
    }

    /// `cvss.rs` scores only v3.0 and v3.1 vectors, so a v4-only advisory carries no
    /// score and no band and is therefore *unrated* — which fails a `max_cvss` gate
    /// unless the project says otherwise.
    #[test]
    fn a_v4_only_advisory_is_unrated_and_fails_by_default() {
        let mut result = checked("openssl = \"0.10\"");
        result.status = DependencyStatus::Vulnerable;
        result.current_vulnerabilities = vec!["CVE-2025-0001".to_owned()];
        result.advisories = vec![Advisory::new("CVE-2025-0001").with_severity(
            AdvisorySeverity::default().with_vector(
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H",
                dependable_core::result::CvssVersion::V4,
            ),
        )];

        let failed = evaluate(&rust(vec![result.clone()]), &policy("max_cvss = 7.0\n"));
        assert!(failed.has_violations());

        let warned = evaluate(
            &rust(vec![result]),
            &policy("max_cvss = 7.0\nunrated_advisories = \"warn\"\n"),
        );
        assert!(!warned.has_violations());
        assert_eq!(warned.warnings().count(), 1);
    }
}
