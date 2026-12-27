//! Handing a URL to the system browser.
//!
//! OSC 8 makes a link clickable in terminals that support it, but plenty do
//! not, and a link nobody can follow is decoration. The `o` key is the fallback
//! that always works.

use std::process::{Command, Stdio};

use url::Url;

/// Ask the desktop to open `url`.
///
/// The child is spawned and never waited on: the browser outlives this process,
/// and blocking the event loop on it would freeze the UI. Its streams go to
/// `/dev/null`, because anything a launcher prints would land on the alternate
/// screen and corrupt the display.
///
/// # Errors
/// Returns an error when `url` is not a web address, and the spawn error when no
/// launcher could be started, so the caller can tell the user rather than
/// appearing to do nothing.
pub fn browser(url: &str) -> std::io::Result<()> {
    launcher(std::env::consts::OS, url)?
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
}

/// The command that opens `url` on `os`, one of [`std::env::consts::OS`].
///
/// `url` comes from a registry response, so it is parsed rather than recognised by
/// its first characters, and what is launched is the parsed form: a quote or a space
/// in it is percent-encoded. It is one argument of a program that is not a command
/// interpreter, so `&`, `|`, `^` and `%` are only characters in an address.
fn launcher(os: &str, url: &str) -> std::io::Result<Command> {
    let parsed = Url::parse(url)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "only http and https links can be opened",
            )
        })?;
    let (program, args): (&str, &[&str]) = match os {
        "macos" => ("open", &[]),
        // What `start` ends up calling, without `cmd` reading the address first.
        "windows" => ("rundll32", &["url.dll,FileProtocolHandler"]),
        _ => ("xdg-open", &[]),
    };
    let mut command = Command::new(program);
    command.args(args).arg(parsed.as_str());
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_web_urls_are_opened() {
        // A registry controls this string; a launcher must not be handed a
        // local path or anything else it might interpret.
        for url in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "; rm -rf /",
            "ftp://example.com",
            "https://",
            "https://exa mple.com/",
            "",
        ] {
            assert!(browser(url).is_err(), "{url} must be refused");
        }
    }

    #[test]
    fn no_shell_reads_the_address() {
        for (os, program) in [
            ("windows", "rundll32"),
            ("macos", "open"),
            ("linux", "xdg-open"),
        ] {
            for (url, opened) in [
                ("https://x.example/&calc.exe", "https://x.example/&calc.exe"),
                ("https://x.example/?a|calc", "https://x.example/?a|calc"),
                ("https://x.example/?a^&calc", "https://x.example/?a^&calc"),
                ("https://x.example/%PATH%", "https://x.example/%PATH%"),
                (
                    "https://x.example/\" & calc \"",
                    "https://x.example/%22%20&%20calc%20%22",
                ),
            ] {
                let command = launcher(os, url).expect("a web address");
                assert_eq!(command.get_program(), program);
                let args: Vec<_> = command.get_args().collect();
                assert_eq!(args.last().expect("the address"), &opened, "{os}");
                // Nothing of the address reaches another argument.
                assert_eq!(args.len(), if os == "windows" { 2 } else { 1 });
            }
        }
    }
}
