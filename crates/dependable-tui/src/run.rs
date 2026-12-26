//! The event loop.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use dependable_fetch::{Checker, Ecosystem};
use ratatui::crossterm::event::{self, Event};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::app::{Action, App, Mode};
use crate::data::{self, Message};
use crate::model::{PackageData, PackageKey};
use crate::{TuiError, terminal, ui};

/// How long the selection must sit still before its data is requested.
///
/// Holding a cursor key scrolls through dozens of rows a second; without this,
/// every one of them would start a request nothing will ever display.
const SETTLE: Duration = Duration::from_millis(180);

/// How long to wait for a key before redrawing anyway, so in-flight results and
/// terminal resizes appear promptly.
const TICK: Duration = Duration::from_millis(100);

/// The poll interval while an animation is running.
///
/// At [`TICK`] a 150 ms fade would render a single intermediate frame, which
/// reads as a jump rather than a transition. This is used *only* while a fade
/// is in flight, so an idle UI still wakes ten times a second and no more.
const FRAME: Duration = Duration::from_millis(16);

/// The poll interval while a spinner is turning.
///
/// A spinner steps far more slowly than a fade, and waking at [`FRAME`] for one
/// would draw the same glyph five times over.
const SPIN: Duration = crate::spinner::PERIOD;

/// How the UI was asked to start.
#[derive(Debug, Clone)]
pub struct TuiOptions {
    /// Directory to scan.
    pub path: PathBuf,
    /// How many directories deep to search for manifests.
    pub depth: usize,
    /// The ecosystems to show. A manifest of any other is left out.
    pub ecosystems: Vec<Ecosystem>,
}

/// Run the UI until the user quits.
///
/// # Errors
/// Returns [`TuiError`] if the directory cannot be listed, or the terminal cannot be
/// configured or drawn to, and [`TuiError::Terminated`] if a signal stopped it.
pub async fn run(options: TuiOptions, checker: Arc<Checker>) -> Result<(), TuiError> {
    // A mistyped path would otherwise open an empty tree.
    if let Err(source) = std::fs::read_dir(&options.path) {
        let path = options.path;
        return Err(TuiError::Path { path, source });
    }

    // Refuse before touching raw mode. On Unix crossterm can put `/dev/tty` into
    // raw mode even when our own stdout is a pipe, which would swallow the
    // caller's keystrokes and write escape codes into whatever is reading us.
    if !is_terminal() {
        return Err(TuiError::NotATerminal);
    }

    let (tx, rx) = mpsc::unbounded_channel();
    let background = Background::new()?;
    // Before the terminal changes, so no signal finds it changed and nobody listening.
    background.watch_signals(&tx)?;
    background.discover(&options, tx.clone());

    let mut terminal = terminal::enter()?;
    // Restore the terminal on every exit path, not just the happy one.
    let outcome = event_loop(&mut terminal, checker, &background, tx, rx, options.path).await;
    let restored = terminal::restore();
    outcome.and(restored.map_err(TuiError::from))
}

/// Whether both ends are attached to a terminal.
fn is_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Where everything but drawing runs.
///
/// A runtime waits for its blocking threads when it stops, and neither the walk of a
/// large tree nor a name lookup can be interrupted. On a runtime of the UI's own they
/// can be left behind, so quitting never waits for an answer nobody will see.
struct Background(Option<Runtime>);

impl Background {
    fn new() -> std::io::Result<Self> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        Ok(Self(Some(runtime)))
    }

    /// Run `start` where the tasks it spawns land on this runtime.
    fn within<T>(&self, start: impl FnOnce() -> T) -> T {
        let _entered = self.0.as_ref().map(Runtime::enter);
        start()
    }

    /// Discover projects off the render thread: it reads the filesystem, which on a
    /// large tree is long enough to be felt.
    fn discover(&self, options: &TuiOptions, tx: UnboundedSender<Message>) {
        let options = options.clone();
        self.within(|| {
            tokio::task::spawn_blocking(move || {
                let (projects, notices) =
                    data::discover_enabled(&options.path, options.depth, |ecosystem| {
                        options.ecosystems.contains(&ecosystem)
                    });
                for notice in notices {
                    let _ = tx.send(Message::Notice(notice));
                }
                let _ = tx.send(Message::Projects(projects));
            });
        });
    }

    /// Turn each signal that would end the process into a message, so that the loop
    /// leaves and the terminal is restored. Raw mode keeps Ctrl-C a key press, so an
    /// interrupt here came from another process.
    #[cfg(unix)]
    fn watch_signals(&self, tx: &UnboundedSender<Message>) -> std::io::Result<()> {
        use tokio::signal::unix::{SignalKind, signal};

        self.within(|| {
            for kind in [
                SignalKind::hangup(),
                SignalKind::interrupt(),
                SignalKind::quit(),
                SignalKind::terminate(),
            ] {
                let mut received = signal(kind)?;
                let tx = tx.clone();
                tokio::spawn(async move {
                    if received.recv().await.is_some() {
                        let _ = tx.send(Message::Terminated(kind.as_raw_value()));
                    }
                });
            }
            Ok(())
        })
    }

    /// Windows ends a console process without a signal to catch.
    #[cfg(not(unix))]
    fn watch_signals(&self, _tx: &UnboundedSender<Message>) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// Read keys, apply actions, request data, draw. Never awaits the network.
async fn event_loop(
    terminal: &mut terminal::Tui,
    checker: Arc<Checker>,
    background: &Background,
    tx: UnboundedSender<Message>,
    mut rx: UnboundedReceiver<Message>,
    root: PathBuf,
) -> Result<(), TuiError> {
    let mut app = App::new(Vec::new());
    app.root = Some(root);
    app.scanning = true;
    app.checker = Some(Arc::clone(&checker));
    let mut pending: Option<(PackageKey, std::time::Instant)> = None;
    // Only redraw when something actually changed: an idle UI should cost nothing.
    let mut dirty = true;
    // Where the last frame put the panes and rows, for resolving pointer events.
    let mut geometry = ui::Geometry::default();

    loop {
        if dirty {
            terminal.draw(|frame| {
                geometry = ui::draw(frame, &mut app);
            })?;
            dirty = false;
        }

        if app.quit {
            return Ok(());
        }

        // Drain everything the background tasks have finished.
        while let Ok(message) = rx.try_recv() {
            dirty = true;
            match message {
                Message::Projects(projects) => app.set_projects(projects),
                Message::Package(key, data) => app.set_data(key, data),
                Message::Notice(text) => app.notices.push(text),
                Message::Terminated(signal) => return Err(TuiError::Terminated(signal)),
            }
        }

        // A link the user asked for. Failing to launch is worth saying: the key
        // otherwise looks broken on a machine with no launcher installed.
        if let Some(url) = app.take_open_request() {
            app.message = Some(match crate::open::browser(&url) {
                Ok(()) => format!("opening {url}"),
                Err(error) => format!("could not open {url}: {error}"),
            });
            dirty = true;
        }

        // Start the lookup for a selection that has settled.
        if let Some((key, since)) = pending.clone()
            && since.elapsed() >= SETTLE
        {
            pending = None;
            if !app.packages.contains_key(&key) {
                app.set_data(key.clone(), PackageData::Loading);
                background.within(|| {
                    data::spawn_lookup(Arc::clone(&checker), key, tx.clone());
                });
                dirty = true;
            }
        }

        // Blocking reads happen on this thread, but only for a tick at a time, so
        // results and resizes still surface promptly. A running fade or a turning
        // spinner owes the screen frames, so either shortens the wait for as long
        // as it lasts — the fade by more, since it is the finer of the two.
        let animating = app.animating();
        let busy = app.busy();
        if animating || busy {
            dirty = true;
        }
        let wait = if animating {
            FRAME
        } else if busy {
            SPIN
        } else {
            TICK
        };
        if event::poll(wait)? {
            match event::read()? {
                Event::Key(key) => {
                    if let Some(action) = crate::event::action_for(key, app.mode) {
                        let quitting = action == Action::Quit;
                        app.apply(action);
                        if quitting {
                            return Ok(());
                        }
                        dirty = true;
                    }
                }
                Event::Mouse(mouse) => {
                    if let Some(action) = crate::event::action_for_mouse(
                        mouse,
                        app.mode,
                        &geometry,
                        app.rows(),
                        app.dragging,
                    ) {
                        // Motion reporting delivers an event per cell the
                        // pointer crosses. Redrawing for a hover that landed on
                        // the row it was already on would burn a frame per
                        // pixel of movement across a single row.
                        let redraw = match action {
                            Action::Hover(row) => app.hover != row,
                            _ => true,
                        };
                        app.apply(action);
                        dirty |= redraw;
                    }
                }
                Event::Resize(_, _) => dirty = true,
                _ => {}
            }
        }

        // Queue the current selection if nothing is known about it yet.
        if !matches!(app.mode, Mode::Help | Mode::Notices)
            && let Some(key) = app.selected_key()
            && !app.packages.contains_key(&key)
            && pending.as_ref().is_none_or(|(k, _)| *k != key)
        {
            pending = Some((key, std::time::Instant::now()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn leaving_does_not_wait_for_the_walk() {
        let background = Background::new().expect("a runtime");
        let (started, running) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (finished, done) = std::sync::mpsc::channel();
        background.within(|| {
            tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                // Bounded, so that a drop that does wait fails here and does not hang.
                let _ = held.recv_timeout(Duration::from_secs(20));
                let _ = finished.send(());
            });
        });
        running.recv().expect("the task runs");

        drop(background);

        assert!(done.try_recv().is_err(), "the task is still going");
        drop(release);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_signal_reaches_the_loop_as_a_message() {
        let background = Background::new().expect("a runtime");
        let (tx, mut rx) = mpsc::unbounded_channel();
        background.watch_signals(&tx).expect("signals are watched");

        for (name, number) in [("HUP", 1), ("TERM", 15)] {
            let sent = std::process::Command::new("kill")
                .args([format!("-{name}"), std::process::id().to_string()])
                .status()
                .expect("kill runs");
            assert!(sent.success());
            let message = tokio::time::timeout(Duration::from_secs(20), rx.recv()).await;
            assert!(
                matches!(message, Ok(Some(Message::Terminated(n))) if n == number),
                "{name}: {message:?}"
            );
        }
    }
}
