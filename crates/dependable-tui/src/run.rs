//! The event loop.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use dependable_fetch::{Checker, Ecosystem};
use ratatui::crossterm::event::{self, Event};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::task::JoinHandle;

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

/// How long the loop has to leave by itself once a signal arrives, and then how long
/// putting the terminal back from outside it may take. A loop that still runs answers
/// within a [`TICK`].
const GRACE: Duration = Duration::from_secs(1);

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
    let signals = background.watch_signals()?;
    background.discover(&options, tx.clone());

    let messages = tx.clone();
    let ui = background.within(|| {
        tokio::task::spawn_blocking(move || {
            let mut terminal = terminal::enter()?;
            // Restore the terminal on every exit path, not just the happy one.
            let outcome = event_loop(&mut terminal, checker, tx, rx, options.path);
            let restored = terminal::restore();
            outcome.and(restored.map_err(TuiError::from))
        })
    });
    until_stopped(ui, signals, &messages, terminal::restore_from_outside).await
}

/// Wait for the `ui` to end, or for a signal to end it.
///
/// The loop is asked first, since it knows that it is not drawing. It cannot be relied on:
/// when the terminal is gone, crossterm's `poll` reads end-of-file forever and never
/// returns. So past [`GRACE`] it is left behind, and `undo` puts back what it changed.
async fn until_stopped(
    mut ui: JoinHandle<Result<(), TuiError>>,
    mut signals: UnboundedReceiver<i32>,
    messages: &UnboundedSender<Message>,
    undo: impl FnOnce() + Send + 'static,
) -> Result<(), TuiError> {
    let signal = tokio::select! {
        biased;
        Some(signal) = signals.recv() => signal,
        ended = &mut ui => {
            return ended.unwrap_or_else(|error| match error.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(error) => Err(std::io::Error::other(error).into()),
            });
        }
    };
    let _ = messages.send(Message::Terminated(signal));
    if tokio::time::timeout(GRACE, ui).await.is_err() {
        // On a thread nobody joins: writing to a terminal that has stalled can block.
        let (done, undone) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            undo();
            let _ = done.send(());
        });
        let _ = tokio::time::timeout(GRACE, undone).await;
    }
    Err(TuiError::Terminated(signal))
}

/// Whether both ends are attached to a terminal.
fn is_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Where everything runs, the event loop included.
///
/// A runtime waits for its blocking threads when it stops, and neither the walk of a
/// large tree, a name lookup nor a loop stuck in a read can be interrupted. On a runtime
/// of the UI's own they can be left behind, so quitting never waits for an answer nobody
/// will see.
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

    /// Receive each signal that would end the process, so that the terminal is restored
    /// first. Raw mode keeps Ctrl-C a key press, so an interrupt here came from another
    /// process.
    #[cfg(unix)]
    fn watch_signals(&self) -> std::io::Result<UnboundedReceiver<i32>> {
        use tokio::signal::unix::{SignalKind, signal};

        let (tx, signals) = mpsc::unbounded_channel();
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
                        let _ = tx.send(kind.as_raw_value());
                    }
                });
            }
            Ok(signals)
        })
    }

    /// Windows ends a console process without a signal to catch.
    #[cfg(not(unix))]
    fn watch_signals(&self) -> std::io::Result<UnboundedReceiver<i32>> {
        Ok(mpsc::unbounded_channel().1)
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
///
/// Runs inside the background runtime, where the lookups it starts belong.
fn event_loop(
    terminal: &mut terminal::Tui,
    checker: Arc<Checker>,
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
                data::spawn_lookup(Arc::clone(&checker), key, tx.clone());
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
    async fn a_signal_is_received() {
        let background = Background::new().expect("a runtime");
        let mut signals = background.watch_signals().expect("signals are watched");

        for (name, number) in [("HUP", 1), ("TERM", 15)] {
            let sent = std::process::Command::new("kill")
                .args([format!("-{name}"), std::process::id().to_string()])
                .status()
                .expect("kill runs");
            assert!(sent.success());
            let received = tokio::time::timeout(Duration::from_secs(20), signals.recv()).await;
            assert_eq!(received, Ok(Some(number)), "{name}");
        }
    }

    #[tokio::test]
    async fn a_signal_asks_the_loop_to_leave_before_it_is_left_behind() {
        for stuck in [false, true] {
            let background = Background::new().expect("a runtime");
            let (signal, signals) = mpsc::unbounded_channel();
            let (tx, mut rx) = mpsc::unbounded_channel();
            let (release, held) = std::sync::mpsc::channel::<()>();
            let ui = background.within(|| {
                tokio::task::spawn_blocking(move || {
                    if stuck {
                        // Bounded, so that waiting for it fails here and does not hang.
                        let _ = held.recv_timeout(Duration::from_secs(20));
                        return Ok(());
                    }
                    match rx.blocking_recv() {
                        Some(Message::Terminated(signal)) => Err(TuiError::Terminated(signal)),
                        other => panic!("{other:?}"),
                    }
                })
            });
            let (undo, undone) = std::sync::mpsc::channel();
            signal.send(15).expect("it is listening");

            let started = std::time::Instant::now();
            let outcome = until_stopped(ui, signals, &tx, move || {
                let _ = undo.send(());
            })
            .await;

            assert!(matches!(outcome, Err(TuiError::Terminated(15))));
            assert!(started.elapsed() < Duration::from_secs(15));
            assert_eq!(undone.try_recv().is_ok(), stuck, "stuck: {stuck}");
            drop(release);
        }
    }
}
