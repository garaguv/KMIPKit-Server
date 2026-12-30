//! KMIPKit-Server as a library: the whole program, for the `main` of
//! `kmipkit-server` and for that of a vendor, which gives it a name of its own
//! and the plugin compiled into it. `docs/vendor-program.md` is the guide.
//!
//! [`main`], [`Product`], [`BuiltIn`] and [`settings`] are all of it, and they are not
//! stable: before version 1.0 any of them may change in any version.
//!
//! **This package is under the AGPL-3.0-only.** A program that is built with it
//! is one work with it: it is published under the AGPL, or its maker has a
//! commercial licence. This is not legal advice.
//!
//! What the program does, whatever it is called:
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
//! `kmipkit-server tenant` adds a tenant, lists them and removes one:
//! `docs/tenants.md`.
//! `kmipkit-server metrics <socket>` writes its metrics: `docs/metrics.md`.
//! `kmipkit-server check-plugin <file>` checks the plugin of a file against
//! the contract, through its process: `docs/plugin-author.md`.
//! `kmipkit-server --version` says what the program is, what it is built on,
//! and where the source is.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use kmipkit_plugin::{Context, Health};
use kmipkit_plugin_check::{Options, Process, check_with};
use kmipkit_server_core::core::{Core, backend_accepted};
use kmipkit_server_core::door::Door;
use kmipkit_server_core::gate::Gate;
use kmipkit_server_core::store::{AuditLine, Store};
use kmipkit_server_postgres::PgStore;

use crate::config::Config;
use crate::configuration::Configuration;
use crate::console::{Console, File};
use crate::lab::Lab;
use crate::metrics::{Endpoint, Metrics};
use crate::reload::Reload;
use crate::status::{Asked, Now, Status};

mod adopt;
mod audit;
// By its path: `console.rs` is a module of a fuzzer too, which has no server for
// them.
#[path = "console/calls.rs"]
mod calls;
mod compare;
mod config;
mod configuration;
mod console;
#[cfg(test)]
mod extensions;
mod history;
mod lab;
mod machine;
mod metrics;
mod password;
mod plugin;
mod product;
mod program;
mod reload;
mod restored;
pub mod settings;
mod status;
mod tenant;

pub use plugin::BuiltIn;
pub use product::Product;

// The program `kmipkit-server`, for the tests to have its plugins and what it
// says of them.
#[cfg(test)]
extern crate self as kmipkit_server;
#[cfg(test)]
#[allow(dead_code)]
#[path = "bin/kmipkit-server.rs"]
mod this_program;

/// The commands. The name of the program is put in it.
const USAGE: &str = "\
usage: kmipkit-server run <configuration file>
       kmipkit-server validate <configuration file>
       kmipkit-server create-master-key <new file>
       kmipkit-server hash-password   (reads it from the standard input)
       kmipkit-server lab <lab file> <folder>
       kmipkit-server health <address and port>
       kmipkit-server status <status_socket of the server>
       kmipkit-server metrics <status_socket of the server>
       kmipkit-server compare <status_socket of the server>
       kmipkit-server key adopt <status_socket of the server>
           --owner <client> [--state pre-active|active|deactivated]
           [--key <name or label>]... [--apply]
       kmipkit-server tenant add <configuration file> <name>
       kmipkit-server tenant list <configuration file>
       kmipkit-server tenant remove <status_socket of the server> <name>
           --keys destroy|leave [--apply]
       kmipkit-server restored <configuration file>
       kmipkit-server restored accept <status_socket of the server>
       kmipkit-server check-plugin <file with the block plugin>
           [--json <file for the report>] [--endurance <seconds>]
       kmipkit-server audit verify <configuration file> [<sent file>...]
       kmipkit-server --version";

/// What the server says each time it starts, whatever the level of its log.
const NOTICE: &str = "KMIPKit-Server is NOT FOR PRODUCTION: it has had no external audit, and it \
                      must not hold keys that protect anything real.";

/// What it says next: what who may come in is not checked against.
const NOT_COVERED: &str = "It does not cover: a stolen certificate, which is the client until the \
                           file denies it and is read again (no CRL and no OCSP is asked); and \
                           whoever administers this machine or its database, who can use or \
                           change what is in them.";

/// The files of the page of the console, which `build.rs` found: none without
/// the feature `console`.
static FILES: &[File] = include!(concat!(env!("OUT_DIR"), "/console.rs"));

/// Does what the command line asks for, as `product`, and answers what the
/// program ends with. It is all that the `main` of a program has to do:
///
/// ```no_run
/// use kmipkit_plugin_fake::FakePlugin;
/// use kmipkit_server::{BuiltIn, Product};
///
/// static ACME: Product = Product {
///     vendor: "Acme",
///     name: "Acme KMS",
///     version: env!("CARGO_PKG_VERSION"),
///     source: Some("https://example.com/acme-kms"),
///     notice: true,
///     plugins: &[BuiltIn {
///         plugin: || Box::new(FakePlugin::new()),
///         check: |_| Ok(()),
///         files: &[],
///         secret_files: &[],
///         about: "Keeps the keys in memory, and forgets them.",
///         settings: None,
///     }],
/// };
///
/// fn main() -> std::process::ExitCode {
///     kmipkit_server::main(&ACME)
/// }
/// ```
pub fn main(product: &Product) -> ExitCode {
    // Before anything is read: every command but `health` has a secret.
    no_core_dumps();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let plugins = product.plugins;
    let done = match arguments.as_slice() {
        ["run", file] => {
            say_what_it_is(product, false);
            let file = Path::new(file);
            config::load(file, plugins).and_then(|config| run(product, config, Some(file)))
        }
        ["lab", file, folder] => {
            say_what_it_is(product, true);
            lab(product, Path::new(file), Path::new(folder))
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
        ["tenant", "add", file, name] => tenant::add(Path::new(file), name, plugins),
        ["tenant", "list", file] => tenant::list(Path::new(file), plugins),
        ["tenant", "remove", socket, name, asked @ ..] => match tenant::read(name, asked) {
            Ok(asked) => return tenant::ask(socket, &asked),
            Err(error) => Err(error),
        },
        ["restored", "accept", socket] => restored::accept(socket),
        ["restored", file] => restored::mark(Path::new(file), plugins),
        ["hash-password"] => password::hash(),
        ["check-plugin", file, asked @ ..] => check_asked(asked)
            .and_then(|(json, endurance)| check_plugin(plugins, Path::new(file), json, endurance)),
        ["validate", file] => {
            let loaded = config::load(Path::new(file), plugins);
            let checked = loaded.and_then(|config| tenant::check_file(&config));
            checked.map(|()| println!("{file}: valid"))
        }
        ["audit", "verify", file, sent @ ..] => return audit::verify(Path::new(file), sent),
        ["create-master-key", file] => create_master_key(file),
        ["--version"] => {
            println!("{}", product.about().join("\n"));
            Ok(())
        }
        _ => {
            eprintln!("{}", USAGE.replace("kmipkit-server", &called()));
            return ExitCode::from(2);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            complain(error);
            ExitCode::FAILURE
        }
    }
}

/// What the program is called: that of a vendor has its own name.
fn called() -> String {
    let program = std::env::args_os().next().unwrap_or_default();
    let name = Path::new(&program).file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

/// Says why a command did not end well.
fn complain(why: impl std::fmt::Display) {
    eprintln!("{}: {why}", called());
}

/// What a server, or a lab, warns of each time it starts, here and in its
/// console. The notice is for the maker of the program to leave; that of a lab is
/// not.
fn notices(product: &Product, in_lab: bool) -> Vec<&'static str> {
    let lab = in_lab.then_some(lab::NOTICE);
    let ours = |notice| product.notice.then_some(notice);
    let all = [ours(NOTICE), lab, ours(NOT_COVERED)];
    all.into_iter().flatten().collect()
}

/// The first lines of each start, whatever the level of the log: the
/// [`notices`], and what the program is built on, which nobody takes away.
fn say_what_it_is(product: &Product, in_lab: bool) {
    for line in notices(product, in_lab) {
        eprintln!("{line}");
    }
    eprintln!("{}", product.about().join("\n"));
}

/// A laboratory: what is not in its folder is made, and it serves.
fn lab(product: &Product, file: &Path, folder: &Path) -> Result<(), String> {
    let lab = Lab::make(folder)?;
    let config = config::load_lab(file, &lab, product.plugins)?;
    if config.console.is_some() {
        eprintln!("{}", lab.how_to_open_the_console());
    }
    run(product, config, None)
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
    plugins: &[BuiltIn],
    file: &Path,
    json: Option<&Path>,
    endurance: Option<Duration>,
) -> Result<(), String> {
    let config = config::load_plugin(file, plugins)?;
    log_from(log::LevelFilter::Info)?;
    let program = config.program.as_ref();
    let started = program
        .map(|program| program.start(log::LevelFilter::Info, false))
        .transpose()?;
    let timeout = config
        .timeout
        .unwrap_or(kmipkit_server_core::core::Settings::default().call_timeout);
    let name = &config.name;
    let plugin = plugin::find(plugins, name, config.process.as_ref(), timeout)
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

/// Looks at which backend the plugin has, before anything is asked of it: in
/// another than that of the catalogue every key would look lost, and a *Destroy*
/// would seem done while the key stays in the first one (decision 0090).
/// `written` is the one the file says.
fn the_backend(
    catalogue: &PgStore,
    identity: Option<String>,
    written: Option<&str>,
) -> Result<(), String> {
    let of_the_catalogue = |error| format!("the catalogue: {error}");
    let Some(identity) = identity else {
        if let Some(written) = written {
            return Err(format!(
                "plugin.backend is {written:?}, and the backend does not say which one it is: \
                 take the setting out"
            ));
        }
        if let Some(kept) = catalogue.backend().map_err(of_the_catalogue)? {
            log::warn!(
                "the keys of the catalogue are in the backend {kept:?}, and the plugin does not \
                 say which one it has: nobody looks whether it is that one"
            );
        }
        return Ok(());
    };
    if let Some(written) = written.filter(|written| *written != identity) {
        return Err(format!(
            "plugin.backend is {written:?}, and the backend is {identity:?}"
        ));
    }
    let line = |was: &str| backend_accepted(was, &identity);
    let accepted = written.map(|_| &line as &dyn Fn(&str) -> AuditLine);
    let was = catalogue
        .in_backend(Context::DEFAULT_TENANT, &identity, accepted)
        .map_err(of_the_catalogue)?;
    match was {
        None => log::info!("the backend is {identity:?}"),
        Some(was) => log::warn!(
            "the keys of the catalogue were in the backend {was:?}, and plugin.backend says that \
             they are in {identity:?} now. Compare the two: kmipkit-server compare"
        ),
    }
    Ok(())
}

/// Serves until it is told to stop. `file` is what it reads again when it is
/// told to; a lab has none, and ends with its terminal.
fn run(product: &Product, config: Config, file: Option<&Path>) -> Result<(), String> {
    log_from(config.log_level)?;
    let started_at = SystemTime::now();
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
    let process = config.plugin.process.as_ref();
    // Ended when everything below it is closed.
    let program = config.plugin.program.as_ref();
    let _started = program
        .map(|program| program.start(config.log_level, true))
        .transpose()?;
    let plugin = plugin::find(product.plugins, name, process, timeout)
        .map_err(|error| format!("the plugin {name}: {error}"))?;
    // The catalogue of a lab is of a lab: neither does a server open it
    // with `run`, nor a lab that of a server.
    let owner = match in_lab {
        true => format!("{name}, in a lab"),
        false => name.clone(),
    };
    let catalogue = PgStore::open(&config.catalogue, &owner)
        .map_err(|error| format!("the catalogue: {error}"))?;
    let tenants = catalogue.tenants();
    let tenants = tenants.map_err(|error| format!("the catalogue: {error}"))?;
    tenant::check(&config.clients, &tenants)?;
    let catalogue = Arc::new(catalogue);
    let backend = plugin::open(&*plugin, &config.plugin.settings)
        .map_err(|error| format!("the plugin {name}: {error}"))?;
    let identity = backend.capabilities().identity;
    the_backend(&catalogue, identity, config.plugin.backend.as_deref())?;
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
    let overview = calls::overview::Overview::new(&config);
    let configuration = Configuration::new(product.plugins, file, config.said)?;
    let configuration = Arc::new(configuration);
    let sent_out = config.audit.is_some();
    let store: Arc<dyn Store> = catalogue.clone();
    let trail = Arc::new(audit::Trail::new(Arc::clone(&store), config.audit));
    let reload = Arc::new(Reload::default());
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
    let known_as = (product.vendor, product.information());
    let mut door = Door::open(
        &config.door,
        known_as,
        config.clients,
        permissions,
        operations,
    )?;
    let address = door.address()?;
    let https = door.https_address()?;
    let version = plugin.info().version;
    let metrics = Metrics::new(Arc::clone(&core), [name.clone(), version], sent_out);
    let metrics = Arc::new(metrics);
    let mut looked_at = None;
    let says = notices(product, in_lab);
    let console = match &config.console {
        None => None,
        Some(settings) => {
            let server = Arc::new(calls::Server {
                core: Arc::clone(&core),
                store,
                configuration: Arc::clone(&configuration),
                reload: Arc::clone(&reload),
                trail: Arc::clone(&trail),
                metrics: Arc::clone(&metrics),
                plugin: (plugin.info(), process.map(|process| process.socket.clone())),
                what: OnceLock::new(),
                node: (catalogue.node(), started_at),
                under_way: Arc::default(),
                overview: Arc::new(overview),
                verification: Arc::new(calls::Verification::new(
                    config.catalogue.audit_key,
                    Arc::clone(&stop),
                )),
            });
            looked_at = Some(Arc::clone(&server));
            let console = Console::new(product, says.clone(), FILES, calls::TABLE, server);
            metrics.console.get_or_init(|| console.requests());
            let opened = door.open_console(&config.door, settings, Box::new(console));
            Some(opened.map_err(|error| format!("console.address: {error}"))?)
        }
    };
    for address in https.iter().chain(&console).chain([&address]) {
        if in_lab && !address.ip().is_loopback() {
            log::warn!("the lab was asked to listen beyond this machine: {address}");
        }
    }
    let status = config.status_socket.as_deref().map(Status::open);
    let status = status.transpose()?;
    let endpoint = config.metrics.map(Endpoint::open).transpose()?;
    if let Some(server) = &looked_at {
        let of_the_metrics = endpoint.as_ref().map(Endpoint::address).transpose()?;
        let listens = [Some(address), https, console, of_the_metrics];
        let program = (product, &*says, in_lab);
        let what = calls::server::described(server, program, &config.door, listens);
        server.what.get_or_init(|| what);
    }
    // First the other: `listening on` alone says that the server attends.
    if let Some(https) = https {
        log::info!("HTTPS on {https}");
    }
    if let Some(console) = console {
        log::info!("the console is at https://{console}/");
    }
    log::info!("listening on {address}");
    let measured = || {
        let fails = (trail.failed().is_some(), reload.failed().is_some());
        metrics.text(&door.numbers(), fails)
    };
    std::thread::scope(|scope| {
        if let Some(file) = file {
            let (reload, core, door) = (&reload, &*core, &door);
            let (configuration, flags) = (&configuration, (&*read_again, &*stop));
            let file = (file, product.plugins, written);
            scope.spawn(move || reload.run(file, configuration, (core, door), flags));
        }
        if status.is_some() || endpoint.is_some() || console.is_some() {
            scope.spawn(|| metrics.look(&*catalogue, &stop));
        }
        if let Some(server) = &looked_at {
            let counted = (door.numbers().items, core.gate().counts().calls);
            let stop = &*stop;
            scope.spawn(move || server.overview.watch(counted, stop));
        }
        if let Some(endpoint) = &endpoint {
            scope.spawn(|| endpoint.run(&stop, measured));
        }
        if let Some(status) = &status {
            scope.spawn(|| {
                let now = || Now::ask(&core, &reload, &trail);
                let how = || status::text(now()) + &product.status();
                status.run(&stop, how, measured, |asked, asks| match asked {
                    Asked::Compare => compare::tell(&core, &stop, asks),
                    Asked::Adopt => {
                        adopt::tell(&core, &|client| door.tenant_of(client), &stop, asks);
                    }
                    Asked::RemoveTenant => tenant::tell(&core, &door, &stop, asks),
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
