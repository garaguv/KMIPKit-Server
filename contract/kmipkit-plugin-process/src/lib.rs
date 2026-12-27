//! Makes a process of a plugin of KMIPKit-Server.
//!
//! A plugin is written against the contract, the package `kmipkit-plugin`,
//! and knows nothing of processes. This package puts it in one of its own:
//! it makes the socket, lets in the server and nobody else, reads each call,
//! gives it to the plugin and writes its answer. Decision 0031 has the
//! reasons, and `docs/plugin-author.md` the way from an empty folder.
//!
//! The `main` of a plugin is this:
//!
//! ```no_run
//! # use kmipkit_plugin_fake::FakePlugin as AcmePlugin;
//! fn main() -> std::process::ExitCode {
//!     kmipkit_plugin_process::run(AcmePlugin::new())
//! }
//! ```
//!
//! and it is started so, with the number of the user the server runs as:
//!
//! ```text
//! kmipkit-acme --socket /run/kmipkit-acme/plugin.sock --server-user 991
//! ```
//!
//! # What it does for the plugin
//!
//! - **Who connects.** The kernel says which user is at the other end, before
//!   a byte is read. Any other than that of the server is refused, though it
//!   can open the socket.
//! - **One server at a time.** A second connection waits up to
//!   [5 seconds](TURN) for the first to end, and is closed. The backend
//!   belongs to the connection that opened it, and is closed with it.
//! - **What arrives is measured first**: its size, its entries and its
//!   deadline. A call that comes late does not reach the backend, and there
//!   are never more in it than its `max_concurrent`, nor than 512.
//! - **Threads.** Each call runs in one of its own, so a plugin may block.
//! - **Ending.** `SIGTERM` and `SIGINT` let the calls under way end, for
//!   [30 seconds](FINISHING), and then close the backend. A call that changes
//!   something is waited for without a limit: if it must be cut, it is the
//!   system that does it.
//!
//! # Secrets
//!
//! Keys and clear data cross this process. The buffer in which a request is
//! put together is erased, and so are the one an answer is written in and the
//! `Secret`s of the contract. **The buffers of the HTTP/2 library and of the
//! kernel are not**, on the way in nor on the way out: a small answer, as an
//! exported key, is copied whole there. So there are **no core dumps**, and
//! swap is turned off where the process is started: the unit of systemd has
//! it.
//!
//! The log has names of calls, sizes, times and kinds of error. **The text of
//! a panic is never written**, only where it was: a plugin that panics may
//! have a request in it. What the plugin itself logs is its own to keep clean.
//!
//! # What it changes in the process
//!
//! [`serve`] sets the hook of the panics, turns the core dumps off, and
//! changes the umask for the instant in which the socket is made. Call it
//! from `main`, before the plugin starts threads.

use std::ffi::OsString;
use std::future::{Future, poll_fn};
use std::io::Write;
use std::path::PathBuf;
use std::pin::pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use kmipkit_plugin::{Plugin, PluginInfo};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{RwLock, Semaphore, watch};
use tokio::time::{sleep, timeout};

use crate::place::Listening;
use crate::session::{MOST_CALLS, Session};

mod frame;
mod place;
#[cfg(test)]
mod process;
mod session;

pub use place::Place;

/// How long a connection waits for the one before it to end.
pub const TURN: Duration = Duration::from_secs(5);

/// How long the calls under way have to end when the process is told to stop.
// Shorter in the tests of this package, as `CLOSING`.
pub const FINISHING: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });

/// How long closing the backend may take after that.
const CLOSING: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });

const USAGE: &str = "--socket <whole path> --server-user <number of the user of the server> \
                     [--log-level off|error|warn|info|debug|trace]";

/// The `main` of a plugin: reads the command line, writes the log on the
/// standard error, and [serves](serve) until it is told to stop.
///
/// A plugin with a command line or a log of its own calls [`serve`], or
/// [`run_with`].
pub fn run(plugin: impl Plugin) -> ExitCode {
    run_with(plugin, std::env::args_os())
}

/// As [`run`], with this command line, whose first word is the name of the
/// program: for one that has options of its own, and has taken them out.
pub fn run_with(plugin: impl Plugin, arguments: impl IntoIterator<Item = OsString>) -> ExitCode {
    let mut arguments = arguments.into_iter();
    let program = arguments.next().unwrap_or_default();
    let (place, level) = match options(arguments) {
        Ok(options) => options,
        Err(why) => {
            say(format_args!("{why}\nusage: {} {USAGE}", program.display()));
            return ExitCode::from(2);
        }
    };
    // One the plugin has set already stays.
    if log::set_logger(&Stderr).is_ok() {
        log::set_max_level(level);
    }
    match serve(plugin, &place) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            say(format_args!("ERROR {why}"));
            ExitCode::FAILURE
        }
    }
}

fn options(
    mut arguments: impl Iterator<Item = OsString>,
) -> Result<(Place, log::LevelFilter), String> {
    let (mut socket, mut server, mut level) = (None, None, None);
    while let Some(name) = arguments.next() {
        let name = name.to_string_lossy().into_owned();
        let place = match name.as_str() {
            "--socket" => &mut socket,
            "--server-user" => &mut server,
            "--log-level" => &mut level,
            _ => return Err(format!("{name}: there is no such option")),
        };
        let value = arguments.next().ok_or(format!("{name}: it has no value"))?;
        if place.replace(value).is_some() {
            return Err(format!("{name}: it is written twice"));
        }
    }
    let socket = PathBuf::from(socket.ok_or("--socket is missing")?);
    let server = server.ok_or("--server-user is missing")?;
    let server = server.to_str().and_then(|user| user.parse().ok());
    let server = server.ok_or("--server-user: it must be a number, as `id -u` gives it")?;
    let level = match level {
        None => log::LevelFilter::Info,
        Some(level) => level
            .to_str()
            .and_then(|level| level.parse().ok())
            .ok_or("--log-level: one of off, error, warn, info, debug and trace")?,
    };
    Ok((Place::new(socket, server)?, level))
}

/// Serves the plugin at a place until the process is told to stop, with
/// `SIGTERM` or `SIGINT`.
///
/// It says what it does with the crate `log`: a plugin that does not use
/// [`run`] sets a logger first.
///
/// It fails if the place is not right or is taken, and if at the end a call
/// was still in the backend, which then was not closed. A thread of the
/// plugin may be running when it returns: end the process.
pub fn serve(plugin: impl Plugin, place: &Place) -> Result<(), String> {
    no_core_dumps();
    // The usual hook writes the text of the panic, and that of a failed
    // `unwrap` or `assert_eq` has the values in it.
    std::panic::set_hook(Box::new(|panic| {
        let place = panic.location().map(ToString::to_string);
        log::error!(
            "a panic at {}. Its text is not written: it may have something of a request",
            place.unwrap_or_default()
        );
    }));

    let info = plugin.info();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        // One more, to open and to close.
        .max_blocking_threads(MOST_CALLS as usize + 1)
        .thread_name("plugin")
        .enable_all()
        .build()
        .map_err(|error| format!("the threads of the plugin: {error}"))?;
    let served = runtime.block_on(attend(Arc::new(plugin), info, place));
    // Not the usual way to drop it, which waits for a call that hangs.
    runtime.shutdown_background();
    served
}

/// What the connections share.
#[derive(Clone)]
struct Shared {
    plugin: Arc<dyn Plugin>,
    info: PluginInfo,
    /// The one place there is for a connection.
    turn: Arc<Semaphore>,
    changes: Arc<RwLock<()>>,
    /// Whether the process was told to stop.
    stop: watch::Receiver<bool>,
}

async fn attend(plugin: Arc<dyn Plugin>, info: PluginInfo, place: &Place) -> Result<(), String> {
    let (tell, mut stop) = watch::channel(false);
    // Before there is a socket to leave behind.
    for kind in [SignalKind::terminate(), SignalKind::interrupt()] {
        let mut told =
            signal(kind).map_err(|error| format!("the stop signals cannot be caught: {error}"))?;
        let tell = tell.clone();
        tokio::spawn(async move {
            told.recv().await;
            tell.send_replace(true);
        });
    }
    let Listening { listener, lock } = place.listen()?;
    let socket = |error| format!("{}: {error}", place.socket().display());
    listener.set_nonblocking(true).map_err(socket)?;
    let listener = UnixListener::from_std(listener).map_err(socket)?;

    log::info!(
        "{} {} listens at {}, for the user {}",
        line(&info.name),
        line(&info.version),
        place.socket().display(),
        place.server()
    );
    if place.server() == rustix::process::geteuid().as_raw() {
        log::warn!(
            "the server is this same user, so nothing keeps one from the memory and the files of \
             the other: this is for a laboratory"
        );
    }
    ready();

    let shared = Shared {
        plugin,
        info,
        turn: Arc::new(Semaphore::new(1)),
        changes: Arc::default(),
        stop: stop.clone(),
    };
    let accepting = tokio::spawn(accept(listener, place.server(), shared.clone()));
    // `tell` is here: it cannot fail.
    stop.wait_for(|told| *told).await.ok();
    log::info!("told to stop: the calls under way end first");
    // Nobody else comes in. The folder is still ours, and so is the socket.
    accepting.abort();
    accepting.await.ok();
    if let Err(error) = std::fs::remove_file(place.socket()) {
        log::warn!("the socket stays: {}", socket(error));
    }

    // The one place is free when the backend is closed.
    let mut closed = timeout(FINISHING + CLOSING, shared.turn.acquire()).await;
    let _none;
    if closed.is_err() {
        log::warn!("a call is still in the backend. One that changes something is waited for");
        // Whoever writes stops those that have not begun, too.
        _none = shared.changes.write().await;
        closed = timeout(CLOSING, shared.turn.acquire()).await;
    }
    drop(lock);
    match closed {
        Ok(_) => log::info!("stopped"),
        Err(_) => {
            return Err(
                "a call that changes nothing was left in the backend, which was not closed"
                    .to_owned(),
            );
        }
    }
    Ok(())
}

/// Lets in the server, and nobody else.
async fn accept(listener: UnixListener, server: u32, shared: Shared) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                // Too many open files, for one: it may pass.
                log::error!("a connection cannot be accepted: {error}");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Who called `connect`, as it was then. It is the kernel that says it.
        let who = match stream.peer_cred() {
            Ok(who) => who,
            Err(error) => {
                log::warn!("refused: the kernel does not say who it is: {error}");
                continue;
            }
        };
        let process = who.pid().unwrap_or_default();
        if who.uid() != server {
            log::warn!(
                "refused: the process {process} of the user {}, who is not that of the server",
                who.uid()
            );
            continue;
        }
        tokio::spawn(connection(stream, process, shared.clone()));
    }
}

/// A connection of the server, when its turn comes.
async fn connection(stream: UnixStream, process: i32, shared: Shared) {
    let turn = timeout(TURN, Arc::clone(&shared.turn).acquire_owned()).await;
    let Ok(Ok(turn)) = turn else {
        log::warn!(
            "refused: the process {process} of the user of the server. Another connection is \
             served, or a call of the one before has not ended"
        );
        return;
    };
    // Who waited for its turn has it before the process that ends.
    if *shared.stop.borrow() {
        return;
    }
    log::debug!("the process {process} connects");
    let session = Arc::new(Session::new(shared.plugin, shared.info, shared.changes));
    let own = Arc::clone(&session);
    let service = service_fn(move |request| Arc::clone(&own).answer(request));
    {
        let mut served = pin!(
            http2::Builder::new(TokioExecutor::new())
                .max_concurrent_streams(MOST_CALLS)
                .serve_connection(TokioIo::new(stream), service)
        );
        let mut stop = shared.stop;
        let mut stop = pin!(async move { stop.wait_for(|told| *told).await.map(drop) });
        let mut cut = None;
        let ended = poll_fn(|context| {
            if cut.is_none() && stop.as_mut().poll(context).is_ready() {
                // What is under way ends, and nothing new begins.
                served.as_mut().graceful_shutdown();
                cut = Some(Box::pin(sleep(FINISHING)));
            }
            if let Some(cut) = &mut cut
                && cut.as_mut().poll(context).is_ready()
            {
                return Poll::Ready(Ok(()));
            }
            served.as_mut().poll(context)
        });
        if let Err(error) = ended.await {
            log::debug!("the connection of the process {process}: {error}");
        }
    }
    session.close().await;
    log::debug!("nothing is left of the connection of the process {process}");
    drop(turn);
}

/// The memory of the process has keys: the kernel writes none of it in a file
/// if it falls, and lets no other process of its user read it.
fn no_core_dumps() {
    #[cfg(target_os = "linux")]
    if let Err(error) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        log::warn!("the core dumps cannot be turned off: {error}");
    }
    #[cfg(not(target_os = "linux"))]
    log::warn!("the core dumps are not turned off: this system has another way");
}

/// Tells systemd that the plugin listens (`Type=notify`), so that the server
/// starts after it. It is one datagram to a path; an abstract address is not
/// written to.
fn ready() {
    let Some(manager) = std::env::var_os("NOTIFY_SOCKET").map(PathBuf::from) else {
        return;
    };
    let told = match manager.is_absolute() {
        true => std::os::unix::net::UnixDatagram::unbound()
            .and_then(|socket| socket.send_to(b"READY=1", &manager))
            .map(drop)
            .map_err(|error| error.to_string()),
        false => Err("NOTIFY_SOCKET is not a path".to_owned()),
    };
    if let Err(error) = told {
        log::warn!("systemd was not told that the plugin is ready: {error}");
    }
}

/// Writes a line on the standard error, or loses it. `eprintln!` panics when
/// it cannot write, on a disk that is full, and the hook of the panics writes
/// too: the process would end in the middle of a call.
fn say(line: std::fmt::Arguments<'_>) {
    writeln!(std::io::stderr(), "{line}").ok();
}

/// A text for one line of the log.
fn line(text: &str) -> String {
    let printed = |c: char| if c.is_control() { ' ' } else { c };
    text.chars().take(500).map(printed).collect()
}

/// The log, on the standard error: a level and a line. What runs the plugin
/// stamps the time.
struct Stderr;

impl log::Log for Stderr {
    /// The lines of the plugin and of this package. Of the libraries below
    /// it, which see the bytes go by, only what is wrong.
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        let below = ["h2", "hyper", "hyper_util", "mio", "tokio"];
        let library = metadata.target().split("::").next().unwrap_or_default();
        metadata.level() <= log::Level::Warn || !below.contains(&library)
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            say(format_args!("{:5} {}", record.level(), record.args()));
        }
    }

    fn flush(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_whole_path_of_a_socket_says_where_to_listen() {
        let read = |arguments: &[&str]| options(arguments.iter().map(OsString::from));
        let good = "/run/kmipkit-acme/plugin.sock";
        let (place, level) = read(&["--server-user", "991", "--socket", good]).unwrap();
        assert_eq!(place, Place::new(good, 991).unwrap());
        assert_eq!(level, log::LevelFilter::Info);
        for wrong in [
            "",
            "plugin.sock",
            "/",
            "/plugin.sock",
            "/run/../tmp/plugin.sock",
            "@kmipkit/plugin",
            "\0kmipkit/plugin",
            "127.0.0.1:5696",
            "[::]:5696",
            "tcp:/run/kmipkit/plugin.sock",
            "unix:/run/kmipkit/plugin.sock",
        ] {
            assert!(
                read(&["--socket", wrong, "--server-user", "991"]).is_err(),
                "{wrong:?}"
            );
        }
        let long = format!("/run/{}/plugin.sock", "a".repeat(100));
        assert!(Place::new(long, 991).is_err());
        for wrong in [
            &["--socket", good][..],
            &["--server-user", "991"],
            &["--socket", good, "--server-user"],
            &["--socket", good, "--server-user", "kmipkit"],
            &["--socket", good, "--server-user", "0"],
            &["--socket", good, "--server-user", "65534"],
            &["--socket", good, "--socket", good, "--server-user", "991"],
            &["--socket", good, "--server-user", "991", "--address", "::1"],
            &[
                "--socket",
                good,
                "--server-user",
                "991",
                "--log-level",
                "loud",
            ],
        ] {
            assert!(read(wrong).is_err(), "{wrong:?}");
        }
    }
}
