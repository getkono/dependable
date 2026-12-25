//! Records what `dependable --version` says about the build: the commit, the profile, the
//! compiler and the time.
//!
//! Nothing here can fail the build. A fact that cannot be established is `unknown`, because
//! a published crate or a source archive has no repository to ask.

use std::path::Path;
use std::process::Command;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// How much of a commit hash is shown.
const SHORT: usize = 12;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    // The build time has to move whenever the binary does, so every source that goes into
    // it is watched, the sibling crates' included where this is a checkout.
    for path in [
        "src",
        "Cargo.toml",
        "../dependable-core/src",
        "../dependable-fetch/src",
        "../dependable-tui/src",
        "../../Cargo.lock",
    ] {
        watch(path);
    }

    let commit = published_commit()
        .or_else(checkout_commit)
        .unwrap_or_else(unknown);
    emit("COMMIT", &commit);
    emit("PROFILE", &env("PROFILE").unwrap_or_else(unknown));
    let rustc = env("RUSTC").and_then(|rustc| output(&rustc, &["--version"]));
    emit("RUSTC", &rustc.unwrap_or_else(unknown));
    emit("BUILT", &built().unwrap_or_else(unknown));
}

/// The commit `cargo package` recorded, for a crate built from crates.io.
///
/// It is asked before git is: an unpacked crate can sit inside somebody else's repository.
fn published_commit() -> Option<String> {
    let info = std::fs::read_to_string(".cargo_vcs_info.json").ok()?;
    let (_, rest) = info.split_once("\"sha1\"")?;
    let sha = rest.split('"').nth(1)?;
    Some(sha.chars().take(SHORT).collect())
}

/// The checkout's commit and its date, where git tracks this crate.
fn checkout_commit() -> Option<String> {
    git(&["ls-files", "--error-unmatch", "Cargo.toml"])?;
    // `HEAD` moves on a checkout and its log on a commit.
    for file in ["HEAD", "logs/HEAD"] {
        if let Some(path) = git(&["rev-parse", "--git-path", file]) {
            watch(&path);
        }
    }
    let shown = git(&["show", "-s", "--format=%H %cI", "HEAD"])?;
    let (sha, date) = shown.split_once(' ')?;
    Some(format!("{} ({date})", sha.get(..SHORT)?))
}

/// The build time in UTC, or `SOURCE_DATE_EPOCH` where a reproducible build sets it.
fn built() -> Option<String> {
    let at = match env("SOURCE_DATE_EPOCH") {
        Some(epoch) => OffsetDateTime::from_unix_timestamp(epoch.parse().ok()?).ok()?,
        None => OffsetDateTime::now_utc().replace_nanosecond(0).ok()?,
    };
    at.format(&Rfc3339).ok()
}

/// Run git against this crate's own repository, whatever a hook exported.
fn git(args: &[&str]) -> Option<String> {
    let mut command = Command::new("git");
    command.args(args);
    for name in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX"] {
        command.env_remove(name);
    }
    stdout(&mut command)
}

fn output(program: &str, args: &[&str]) -> Option<String> {
    stdout(Command::new(program).args(args))
}

fn stdout(command: &mut Command) -> Option<String> {
    let output = command.output().ok().filter(|o| o.status.success())?;
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

/// Rebuild when `path` changes. One that does not exist is left out, because cargo treats
/// it as changed on every build.
fn watch(path: &str) {
    if Path::new(path).exists() {
        println!("cargo:rerun-if-changed={path}");
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn emit(name: &str, value: &str) {
    println!("cargo:rustc-env=DEPENDABLE_BUILD_{name}={value}");
}

fn unknown() -> String {
    "unknown".to_owned()
}
