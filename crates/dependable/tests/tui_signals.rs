//! The UI on a real terminal that goes away, or while it is told to stop.
#![cfg(target_os = "linux")]

use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use rustix::pty::{OpenptFlags, grantpt, ioctl_tiocgptpeer, openpt, unlockpt};
use rustix::termios::{Winsize, tcsetwinsize};

/// Far longer than starting or leaving takes: what a UI that does neither costs a run.
const LIMIT: Duration = Duration::from_secs(20);

/// Both ends of a terminal.
fn terminal() -> (OwnedFd, OwnedFd) {
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
    let screen = openpt(flags | OpenptFlags::CLOEXEC).expect("a pseudo-terminal");
    grantpt(&screen).expect("grantpt");
    unlockpt(&screen).expect("unlockpt");
    let tty: OwnedFd = ioctl_tiocgptpeer(&screen, flags).expect("its other end");
    let size = Winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    tcsetwinsize(&tty, size).expect("a size to draw in");
    (screen, tty)
}

/// Start the UI on a terminal of its own, and wait until it has drawn the one project
/// there is. That project has no dependencies, so nothing is looked up.
fn start(dir: &tempfile::TempDir) -> (Child, File) {
    std::fs::write(dir.path().join("package.json"), "{}").expect("write");
    let (screen, tty) = terminal();
    // `setsid --ctty` makes it the UI's controlling terminal, so that closing it hangs
    // the UI up exactly as closing a window does.
    let child = Command::new("setsid")
        .args(["--ctty", env!("CARGO_BIN_EXE_dependable"), "tui"])
        .arg(dir.path())
        .stdin(tty.try_clone().expect("dup"))
        .stdout(tty)
        .stderr(Stdio::null())
        .spawn()
        .expect("run dependable");

    // The thread gives the terminal back, so that nothing else holds it open.
    let (sent, received) = channel();
    std::thread::spawn(move || {
        let mut screen = File::from(screen);
        let mut drawn = Vec::new();
        let mut buffer = [0; 4096];
        while !String::from_utf8_lossy(&drawn).contains("package.json") {
            let read = screen.read(&mut buffer).expect("the UI is drawing");
            drawn.extend(&buffer[..read]);
        }
        let _ = sent.send(screen);
    });
    let screen = received.recv_timeout(LIMIT).expect("the project is drawn");
    (child, screen)
}

/// The code `child` exits with, killing it if it does not.
fn exit_code(mut child: Child) -> Option<i32> {
    let started = Instant::now();
    while started.elapsed() < LIMIT {
        if let Some(status) = child.try_wait().expect("wait") {
            return status.code();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.kill().expect("kill");
    child.wait().expect("wait");
    panic!("still running after {LIMIT:?}");
}

#[test]
fn closing_the_terminal_ends_the_ui() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (child, screen) = start(&dir);
    drop(screen);
    assert_eq!(exit_code(child), Some(129));
}

#[test]
fn a_signal_puts_the_terminal_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (child, mut screen) = start(&dir);
    let sent = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(sent.success());
    assert_eq!(exit_code(child), Some(143));

    // Ends in an error, because the other end is closed.
    let mut rest = Vec::new();
    let _ = screen.read_to_end(&mut rest);
    let rest = String::from_utf8_lossy(&rest);
    assert!(rest.contains("\u{1b}[?1049l"), "{rest:?}");
}

/// The UI resolves the documented variables as every other command does, so one it cannot
/// understand stops it before it draws.
#[test]
fn a_variable_the_ui_cannot_understand_is_an_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_screen, tty) = terminal();
    let output = Command::new(env!("CARGO_BIN_EXE_dependable"))
        .arg("tui")
        .arg(dir.path())
        .env("DEPENDABLE_CONCURRENCY", "many")
        .env("TERM", "xterm")
        .stdin(tty.try_clone().expect("dup"))
        .stdout(tty)
        .stderr(Stdio::piped())
        .spawn()
        .expect("run dependable")
        .wait_with_output()
        .expect("wait");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("DEPENDABLE_CONCURRENCY"), "{stderr}");
}
