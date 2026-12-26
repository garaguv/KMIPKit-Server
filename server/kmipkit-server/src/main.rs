//! The KMIPKit-Server executable.
//!
//! `kmipkit-server run <file>` reads the configuration file, opens the
//! catalogue and the plugin, listens, and serves until it is told to stop
//! (`SIGTERM` or `SIGINT`). `kmipkit-server validate <file>` reads the
//! file, says whether it is valid, and starts nothing.
//! `kmipkit-server create-master-key <file>` makes a master key for the
//! software plugin. `docs/configuration.md` describes the file.
//!
//! `kmipkit-server hash-password` makes the hash of a password of a user, which
//! it reads from the standard input. While it runs, `SIGHUP` reads the file
//! again: its clients, users and denied certificates.
//!
//! `kmipkit-server lab <file> <folder>` runs a laboratory: a server whose
//! certificates and master key are test ones, made by it.
//! `kmipkit-server health <address>` says whether a server attends there,
//! for whatever watches it. `docs/installation.md` has both.
//! `kmipkit-server status <socket>` says whether that server can serve, and
//! `kmipkit-server compare <socket>` what its catalogue and its backend do not
//! say alike: `docs/compare.md`. `kmipkit-server key adopt <socket>` takes the
//! keys the backend had into the catalogue: `docs/adopt.md`.
//! `kmipkit-server restored <file>` says that the catalogue was restored from a
//! copy, and `kmipkit-server restored accept <socket>` that the server may use
//! it, once it was compared: `docs/backup.md`.
//! `kmipkit-server metrics <socket>` writes its metrics: `docs/metrics.md`.
//! `kmipkit-server check-plugin <file>` checks the plugin of a file against
//! the contract, through its process: `docs/plugin-author.md`.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use kmipkit_plugin::Health;
use kmipkit_plugin_check::{Options, Process, check_with};
use kmipkit_server_core::core::Core;
use kmipkit_server_core::door::Door;
use kmipkit_server_core::gate::Gate;
use kmipkit_server_postgres::PgStore;

use crate::config::Config;
use crate::lab::Lab;
use crate::metrics::{Endpoint, Metrics};
use crate::reload::Reload;
use crate::status::{Asked, Now, Status};

mod adopt;
mod audit;
mod compare;
mod config;
mod lab;
mod metrics;
mod password;
mod plugin;
mod program;
mod reload;
mod restored;
mod status;

/// What the server says each time it starts, whatever the level of its log.
const NOTICE: &str = "KMIPKit-Server is NOT FOR PRODUCTION: it has had no external audit, and it \
                      must not hold keys that protect anything real.";

/// What it says next: what who may come in is not checked against.
const NOT_COVERED: &str = "It does not cover: a stolen certificate, which is the client until the \
                           file denies it and is read again (no CRL and no OCSP is asked); and \
                           whoever administers this machine or its database, who can use or \
                           change what is in them.";

fn main() -> ExitCode {
    // Before anything is read: every command but `health` has a secret.
    no_core_dumps();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let done = match arguments.as_slice() {
        ["run", file] => {
            eprintln!("{NOTICE}\n{NOT_COVERED}");
            let file = Path::new(file);
            config::load(file).and_then(|config| run(config, Some(file)))
        }
        ["lab", file, folder] => {
            eprintln!("{NOTICE}\n{}\n{NOT_COVERED}", lab::NOTICE);
            lab(Path::new(file), Path::new(folder))
        }
        ["health", address] => health(address),
        ["status", socket] => match status::ask(socket) {
            Ok(how) => return how,
            Err(error) => Err(error),
        },
        ["metrics", socket] => status::ask_metrics(socket),
        ["compare", socket] => return compare::ask(socket),
        ["key", "adopt", socket, asked @ ..] => match adopt::Words::read(asked) {
            Ok(words) => return adopt::ask(socket, &words),
            Err(error) => Err(error),
        },
        ["restored", "accept", socket] => restored::accept(socket),
        ["restored", file] => restored::mark(Path::new(file)),
        ["hash-password"] => password::hash(),
        ["check-plugin", file, asked @ ..] => check_asked(asked)
            .and_then(|(json, endurance)| check_plugin(Path::new(file), json, endurance)),
        ["validate", file] => config::load(Path::new(file)).map(|_| println!("{file}: valid")),
        ["audit", "verify", file, sent @ ..] => return audit::verify(Path::new(file), sent),
        ["create-master-key", file] => create_master_key(file),
        _ => {
            eprintln!("usage: kmipkit-server run <configuration file>");
            eprintln!("       kmipkit-server validate <configuration file>");
            eprintln!("       kmipkit-server create-master-key <new file>");
            eprintln!("       kmipkit-server hash-password   (reads it from the standard input)");
            eprintln!("       kmipkit-server lab <lab file> <folder>");
            eprintln!("       kmipkit-server health <address and port>");
            eprintln!("       kmipkit-server status <status_socket of the server>");
            eprintln!("       kmipkit-server metrics <status_socket of the server>");
            eprintln!("       kmipkit-server compare <status_socket of the server>");
            eprintln!("       kmipkit-server key adopt <status_socket of the server>");
            eprintln!("           --owner <client> [--state pre-active|active|deactivated]");
            eprintln!("           [--key <name or label>]... [--apply]");
            eprintln!("       kmipkit-server restored <configuration file>");
            eprintln!("       kmipkit-server restored accept <status_socket of the server>");
            eprintln!("       kmipkit-server check-plugin <file with the block plugin>");
            eprintln!("           [--json <file for the report>] [--endurance <seconds>]");
            eprintln!("       kmipkit-server audit verify <configuration file> [<sent file>...]");
            return ExitCode::from(2);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("kmipkit-server: {error}");
            ExitCode::FAILURE
        }
    }
}

/// A laboratory: what is not in its folder is made, and it serves.
fn lab(file: &Path, folder: &Path) -> Result<(), String> {
    let config = config::load_lab(file, &Lab::make(folder)?)?;
    run(config, None)
}

/// Whether a server attends at `address`. It says nothing to it and closes
/// its side: a server that attends closes the other, and one that hangs,
/// though its port is open, does not. It needs no certificate, asks for
/// nothing and leaves no line in the audit trail.
fn health(address: &str) -> Result<(), String> {
    let wait = Duration::from_secs(5);
    let at: SocketAddr = address
        .parse()
        .map_err(|_| format!("{address}: not an address and a port, as 127.0.0.1:5696"))?;
    let said = TcpStream::connect_timeout(&at, wait).and_then(|mut server| {
        server.set_read_timeout(Some(wait))?;
        server.shutdown(Shutdown::Write)?;
        server.read(&mut [0])
    });
    match said {
        Ok(0) => println!("{address}: a server attends"),
        // This server says nothing to who says nothing.
        Ok(_) => return Err(format!("{address}: what attends is another program")),
        Err(error) => return Err(format!("{address}: nobody attends: {error}")),
    }
    Ok(())
}

/// What follows the file of `check-plugin`: where the JSON goes, and how
/// long the endurance part may take.
fn check_asked<'a>(asked: &[&'a str]) -> Result<(Option<&'a Path>, Option<Duration>), String> {
    let (mut json, mut endurance) = (None, None);
    for two in asked.chunks(2) {
        match *two {
            ["--json", file] => json = Some(Path::new(file)),
            ["--endurance", seconds] => {
                let seconds = seconds.parse();
                let seconds = seconds.map_err(|_| "--endurance takes a number of seconds")?;
                endurance = Some(Duration::from_secs(seconds));
            }
            _ => return Err(format!("check-plugin does not take {}", two.join(" "))),
        }
    }
    Ok((json, endurance))
}

/// Plays the checker of the contract against the plugin of a file, as the
/// server would reach it. It needs no catalogue, no certificate and no
/// client. The checker makes keys in the backend, and destroys them. The
/// report goes to the standard output, and as JSON to a file if one is
/// named. Its endurance part is tried if it is given a time.
fn check_plugin(
    file: &Path,
    json: Option<&Path>,
    endurance: Option<Duration>,
) -> Result<(), String> {
    let config = config::load_plugin(file)?;
    log_from(log::LevelFilter::Info)?;
    let program = config.program.as_ref();
    let started = program
        .map(|program| program.start(log::LevelFilter::Info, false))
        .transpose()?;
    let timeout = config
        .timeout
        .unwrap_or(kmipkit_server_core::core::Settings::default().call_timeout);
    let name = &config.name;
    let plugin = plugin::find(name, config.process.as_ref(), timeout)
        .map_err(|error| format!("the plugin {name}: {error}"))?;
    let settings = kmipkit_plugin::Config::new(config.settings.as_str());
    let mut options = Options::default();
    options.endurance = endurance;
    options.process = match (&started, &config.process) {
        (Some(started), _) => Process::Other(started.id()),
        (None, Some(_)) => Process::Unknown,
        (None, None) => Process::This,
    };
    let report = check_with(&*plugin, &settings, &options);
    println!("{report}");
    if let Some(json) = json {
        std::fs::write(json, report.to_json() + "\n")
            .map_err(|error| format!("{}: {error}", json.display()))?;
    }
    match report.passed() {
        true => Ok(()),
        false => Err(format!("the plugin {name} does not keep the contract")),
    }
}

fn log_from(level: log::LevelFilter) -> Result<(), String> {
    log::set_logger(&Stderr).map_err(|error| error.to_string())?;
    log::set_max_level(level);
    Ok(())
}

/// Serves until it is told to stop. `file` is what it reads again when it is
/// told to; a lab has none, and ends with its terminal.
fn run(config: Config, file: Option<&Path>) -> Result<(), String> {
    log_from(config.log_level)?;
    let in_lab = file.is_none();

    let stop = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        let registered = signal_hook::flag::register(signal, Arc::clone(&stop));
        registered.map_err(|error| format!("the stop signals cannot be caught: {error}"))?;
    }
    let read_again = Arc::new(AtomicBool::new(false));
    if !in_lab {
        signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&read_again))
            .map_err(|error| format!("SIGHUP cannot be caught: {error}"))?;
    }

    // Who the plugin is, then the catalogue, then the backend: a catalogue
    // that was made with another plugin stops the server here, before the
    // backend is touched, and none is made with a name nobody has.
    let name = &config.plugin.name;
    let timeout = config.core.call_timeout;
    // Ended when everything below it is closed.
    let program = config.plugin.program.as_ref();
    let _started = program
        .map(|program| program.start(config.log_level, true))
        .transpose()?;
    let plugin = plugin::find(name, config.plugin.process.as_ref(), timeout)
        .map_err(|error| format!("the plugin {name}: {error}"))?;
    // The catalogue of a lab is of a lab: neither does a server open it
    // with `run`, nor a lab that of a server.
    let owner = match in_lab {
        true => format!("{name}, in a lab"),
        false => name.clone(),
    };
    let catalogue = PgStore::open(&config.catalogue, &owner)
        .map_err(|error| format!("the catalogue: {error}"))?;
    let catalogue = Arc::new(catalogue);
    let backend = plugin::open(&*plugin, &config.plugin.settings)
        .map_err(|error| format!("the plugin {name}: {error}"))?;
    let gate = Gate::new(backend);
    match gate.ask_health(timeout) {
        Health::Ok => log::info!("the plugin {name} is open, and its backend is well"),
        Health::Degraded(why) => log::warn!("the plugin {name} is open, degraded: {why}"),
        Health::Down(why) => log::error!(
            "the plugin {name} is open and its backend is down: {why}. What needs it fails \
             until it is back"
        ),
    }
    let written = config.written();
    let core = Arc::new(Core::new(
        Box::new(Arc::clone(&catalogue)),
        gate,
        config.core,
    ));

    if core.held().is_some() && config.status_socket.is_none() {
        return Err(
            "the catalogue was restored from a copy, and is accepted through the status_socket, \
             which the file does not have: docs/backup.md"
                .to_owned(),
        );
    }

    let permissions = Box::new(config.permissions);
    let operations = Box::new(Arc::clone(&core));
    let door = Door::open(&config.door, config.clients, permissions, operations)?;
    let address = door.address()?;
    if in_lab && !address.ip().is_loopback() {
        log::warn!("the lab was asked to listen beyond this machine: {address}");
    }
    let status = config.status_socket.as_deref().map(Status::open);
    let status = status.transpose()?;
    let endpoint = config.metrics.map(Endpoint::open).transpose()?;
    let reload = Reload::default();
    log::info!("listening on {address}");
    let version = plugin.info().version;
    let sent_out = config.audit.is_some();
    let metrics = Metrics::new(&core, &door, (name, version), sent_out);
    let trail = audit::Trail::new(&*catalogue, config.audit);
    let measured = || metrics.text(trail.failed().is_some(), reload.failed().is_some());
    std::thread::scope(|scope| {
        if let Some(file) = file {
            let (reload, core, door) = (&reload, &*core, &door);
            let flags = (&*read_again, &*stop);
            scope.spawn(move || reload.run((file, written), (core, door), flags));
        }
        if status.is_some() || endpoint.is_some() {
            scope.spawn(|| metrics.look(&*catalogue, &stop));
        }
        if let Some(endpoint) = &endpoint {
            scope.spawn(|| endpoint.run(&stop, measured));
        }
        if let Some(status) = &status {
            scope.spawn(|| {
                let how = || {
                    status::text(Now {
                        catalogue: core.catalogue_attends(),
                        restored: core.held(),
                        backend: core.backend(),
                        backend_used: core.gate().is_open(),
                        configuration: reload.failed(),
                        audit: trail.failed(),
                        audit_stops: core.audit_is_stuck(),
                        comparison: compare::last(&core.last_comparison()),
                    })
                };
                status.run(&stop, how, measured, |asked, asks| match asked {
                    Asked::Compare => compare::tell(&core, &stop, asks),
                    Asked::Adopt => {
                        adopt::tell(&core, &|client| door.has_client(client), &stop, asks);
                    }
                    Asked::Restored => restored::tell(&core, asks),
                    // Answered already.
                    Asked::Metrics => {}
                });
            });
        }
        // The task of the journal: what an earlier run left half done is
        // settled now, and what this one leaves, every few seconds.
        scope.spawn(|| core.run(&stop));
        // What compares the catalogue with the backend, now and then.
        scope.spawn(|| core.watch(&stop));
        // That of the audit trail: the chain, and sending it out.
        let chaining = scope.spawn(|| trail.run(&stop, || core.audit_is_sent()));
        door.run(&stop);
        chaining.thread().unpark();
    });
    // What the last requests wrote.
    trail.pass(|| ());
    log::info!("stopped");
    Ok(())
}

/// The memory of the server has keys, and what is sent to a plugin and what
/// comes from it: the kernel writes none of it in a file if the server
/// falls, and lets no other process of its user read it.
fn no_core_dumps() {
    #[cfg(target_os = "linux")]
    if let Err(error) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        eprintln!("the core dumps of the server cannot be turned off: {error}");
    }
    #[cfg(not(target_os = "linux"))]
    eprintln!("the core dumps of the server are not turned off: this system has another way");
}

/// Makes a master key of the software plugin in a new file, which only
/// its owner can open. A file that is there is never written over.
fn create_master_key(file: &str) -> Result<(), String> {
    kmipkit_plugin_software::create_master_key_file(Path::new(file))
        .map_err(|error| format!("{file}: {error}"))?;
    println!(
        "{file}: a new master key, for its owner only. Keep a copy of it, and never beside the \
         copies of the catalogue: without it the catalogue opens no key."
    );
    Ok(())
}

/// The log, on the standard error: a level and a line. What runs the
/// server stamps the time.
struct Stderr;

impl log::Log for Stderr {
    /// The lines of the server, and from its libraries only what is wrong:
    /// theirs are written for their own users. Of the client the KMIP
    /// bridge is, nothing: each request the other server refuses is an error
    /// for it, and the server says those with the number of the request.
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        let target = metadata.target();
        let is_wrong = metadata.level() <= log::Level::Warn;
        target.starts_with("kmipkit_server") || (is_wrong && target != kmipkit::logging::CLIENT)
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            // A line that cannot be written is lost: `eprintln!` would panic,
            // on a disk that is full, in the middle of a request.
            writeln!(std::io::stderr(), "{:5} {}", record.level(), record.args()).ok();
        }
    }

    fn flush(&self) {}
}
