//! The door of the server: the listener, the connections and their limits.
//!
//! Everything a stranger can send arrives here first. A connection is a
//! thread, and there is a limit to how many there are
//! (`docs/decisions/0003-a-synchronous-core-one-thread-per-connection.md`).
//! TLS, and reading a message off a connection, are the listener's of
//! `kmipkit`; what a message is answered is in [`request`], and who sent
//! it, in [`clients`]. `docs/configuration.md` has the settings.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kmipkit::Secret;
use kmipkit::codec::Naming;
use kmipkit::protocol::operations::ServerInformation;
use kmipkit::transport::listener::{Closer, Incoming, Listener, ListenerConfig, is_accept_timeout};
use kmipkit::transport::tls::TlsVersion;
use kmipkit::transport::{Encoding, Error as Transport, Responder as _};
use openssl::asn1::Asn1Time;
use openssl::pkey::PKey;
use openssl::x509::{X509, X509Ref};

use crate::core::of_tenant;
use crate::counts::Done;

pub mod balancer;
#[cfg(feature = "lab")]
pub mod certificates;
pub mod clients;
pub mod console;
pub mod passwords;
pub mod request;
#[cfg(feature = "testing")]
pub mod testing;
mod tickets;
mod turned;
pub mod users;
mod withheld;

use console::Console;

pub use balancer::Network;
pub use clients::{
    Clients, Enrolment, Permissions, Wrapping, WrittenPermissions, seen, sha256_from_hex,
    subject_text,
};
pub use kmipkit::s2c::Refusal;
pub use passwords::PasswordHash;
pub use request::{Call, NoOperations, OPERATIONS, Operations, Step, Way};
pub use tickets::TicketKeeper;
pub(crate) use tickets::verifier;
pub use users::{MAKE_USERS, MadeUser, Manager, SERVER_OWNER, Who};

/// Where the server listens, and as whom.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The address and port, such as `0.0.0.0:5696`.
    pub address: String,
    /// The certificate of the server, in a PEM file, followed by its chain.
    pub certificate_file: PathBuf,
    /// Its private key, in a PEM file.
    pub key_file: PathBuf,
    /// The authorities that may have signed the certificate of a client,
    /// in a PEM file. A client without one of theirs ends at the handshake.
    pub client_ca_file: PathBuf,
    /// The second door, over HTTPS, if there is one.
    pub https: Option<Https>,
    /// The balancers, of every door: each connection from one begins with
    /// the header that says who connected to it ([`balancer`]). Empty: none.
    pub balancers: Vec<balancer::Network>,
    /// The oldest TLS it speaks. TLS 1.2, unless told.
    pub minimum_tls: TlsVersion,
    /// The cipher suites of TLS 1.3, by their names, the preferred first.
    /// Empty: the three of OpenSSL, [`SUITES`].
    pub tls13_suites: Vec<String>,
    /// How much of everything a client may take, by both doors together.
    pub limits: Limits,
}

/// The door over HTTPS: the same certificates, clients and limits, on an
/// address of its own (`docs/decisions/0077-kmip-over-https.md`).
#[derive(Debug, Clone)]
pub struct Https {
    /// The address and port, such as `0.0.0.0:8443`.
    pub address: String,
    /// The path of the requests: `/kmip`.
    pub path: String,
    /// Whether JSON and XML are read also in the forms that others write and
    /// the Profiles do not define.
    pub accept_other_forms: bool,
}

/// The cipher suites of TLS 1.3 that can be chosen, in the order of OpenSSL.
pub const SUITES: [&str; 3] = [
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
];

/// The port of KMIP.
const PORT: u16 = 5696;

impl Settings {
    /// Whether the door fulfils the *Basic Authentication Suite* of the
    /// profiles 2.0 and 2.1 (section 3.1), which every server profile asks
    /// for: TLS 1.3 with its two cipher suites and no other, and the port of
    /// KMIP. Of TLS 1.2 it names suites this door does not have.
    pub fn basic_suite(&self) -> bool {
        let has = |suite: &str| self.tls13_suites.iter().any(|one| one == suite);
        let port =
            |mut all: std::vec::IntoIter<SocketAddr>| all.all(|address| address.port() == PORT);
        self.minimum_tls == TlsVersion::Tls13
            && has(SUITES[0])
            && has(SUITES[1])
            && !has(SUITES[2])
            && self.address.to_socket_addrs().is_ok_and(port)
    }

    /// Whether the door could open with these files and this address,
    /// without opening it. The error starts with the setting that is wrong,
    /// and quotes nothing of a file.
    pub fn check(&self) -> Result<(), String> {
        if let Err(error) = self.address.to_socket_addrs() {
            return Err(format!("address: {error}"));
        }
        if let Some(https) = &self.https {
            if let Err(error) = https.address.to_socket_addrs() {
                return Err(format!("https.address: {error}"));
            }
            let path = https.path.as_bytes();
            if !path.starts_with(b"/") || !path.iter().all(u8::is_ascii_graphic) {
                let why = "it starts with / and has no spaces and nothing beyond ASCII";
                return Err(format!("https.path: {why}"));
            }
        }
        let unknown = |suite: &&String| !SUITES.contains(&suite.as_str());
        if let Some(suite) = self.tls13_suites.iter().find(unknown) {
            let all = SUITES.join(", ");
            return Err(format!(
                "tls13_cipher_suites: {suite:?} is not one of {all}"
            ));
        }
        let read = |setting: &str, file: &PathBuf| {
            std::fs::read(file).map_err(|error| format!("{setting}: {error}"))
        };
        let certificates = |setting: &str, file: &PathBuf| {
            X509::stack_from_pem(&read(setting, file)?)
                .ok()
                .filter(|certificates| !certificates.is_empty())
                .ok_or_else(|| format!("{setting}: it cannot be read as PEM certificates"))
        };
        certificates("client_ca_file", &self.client_ca_file)?;
        let chain = certificates("certificate_file", &self.certificate_file)?;
        let key = Secret::new(read("key_file", &self.key_file)?);
        // With no password: OpenSSL would ask for one at the terminal.
        let key = PKey::private_key_from_pem_callback(&key, |_| Ok(0))
            .map_err(|_| "key_file: it cannot be read as a private key in PEM with no password")?;
        match chain[0].public_key() {
            Ok(public) if public.public_eq(&key) => Ok(()),
            _ => Err("key_file: it is not the key of certificate_file".to_owned()),
        }
    }
}

/// The limits of the door. Each is a setting, with a default.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Connections at once, the ones still in their handshake too. 256.
    /// Half of them at most are handshakes of one machine.
    pub max_connections: usize,
    /// Connections at once of one client. 16.
    pub max_connections_per_client: usize,
    /// The largest request, in bytes. 1 MiB.
    pub max_request_bytes: usize,
    /// The most items in one request. 64.
    pub max_batch_items: usize,
    /// The largest response, in bytes, for a client that asks for no less.
    /// 16 MiB. What does not fit is answered *Response Too Large*.
    pub max_response_bytes: usize,
    /// The deepest nesting of structures in a request. 32.
    pub max_depth: usize,
    /// How long the whole TLS handshake may take. 10 seconds.
    pub handshake_timeout: Duration,
    /// How long a connection may say nothing: between two requests, and
    /// between two parts of one. 60 seconds.
    pub idle_timeout: Duration,
    /// How long the requests being answered have to end when the server
    /// is told to stop. 10 seconds.
    pub shutdown_timeout: Duration,
    /// Wrong passwords in a row of a user from an address that bring no
    /// wait. 5.
    pub password_failures: u32,
    /// The longest wait the next ones bring. 15 minutes.
    pub password_longest_wait: Duration,
    /// The longest a ticket of *Login* lasts. An hour.
    pub ticket_longest: Duration,
    /// Tickets of one user that are good at once. 16.
    pub tickets_per_user: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_connections: 256,
            max_connections_per_client: 16,
            max_request_bytes: 1024 * 1024,
            max_batch_items: 64,
            max_response_bytes: 16 * 1024 * 1024,
            max_depth: 32,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            shutdown_timeout: Duration::from_secs(10),
            password_failures: 5,
            password_longest_wait: Duration::from_secs(15 * 60),
            ticket_longest: Duration::from_secs(60 * 60),
            tickets_per_user: 16,
        }
    }
}

/// The door, listening.
pub struct Door {
    listener: Listener,
    https: Option<Listener>,
    console: Option<(Listener, Arc<Console>)>,
    shared: Arc<Shared>,
}

/// Which of its doors a connection came by.
#[derive(Clone)]
enum By {
    Tls,
    Https,
    Console(Arc<Console>),
}

/// The connections the door has counted, for the metrics of the server: those
/// it let in, and those it closed, by why.
#[derive(Default)]
pub struct Counts {
    /// Of a client, that was attended.
    pub accepted: AtomicU64,
    /// [`Limits::max_connections`] were open.
    pub too_many: AtomicU64,
    /// Its machine had half of them in their handshake.
    pub too_many_handshakes: AtomicU64,
    /// It came from a balancer, and not with the header it has to have.
    pub no_header: AtomicU64,
    /// Its client had [`Limits::max_connections_per_client`].
    pub too_many_of_the_client: AtomicU64,
    /// The handshake of TLS failed: no certificate, one of another
    /// authority or one that has expired among the reasons.
    pub tls: AtomicU64,
    /// It ended before it said anything, as a probe of the health does.
    pub silent: AtomicU64,
    /// Its certificate is not that of a client.
    pub not_enrolled: AtomicU64,
    /// Its certificate is denied.
    pub denied: AtomicU64,
    /// It came to the door of the console, which its client has not.
    pub no_console: AtomicU64,
    /// The system had no file or no thread for it.
    pub system: AtomicU64,
}

/// What a door has counted and has now, for the metrics of the server.
pub struct Numbers<'a> {
    /// The items of the requests that were answered, by operation and by
    /// *Result Reason*.
    pub items: &'a Done,
    /// The connections of KMIP it let in and closed since it opened.
    pub counts: &'a Counts,
    /// Those that are open.
    pub open: usize,
    /// [`Limits::max_connections`].
    pub most: usize,
    /// The connections of the console and its sessions, if it is open.
    pub console: Option<(&'a Places, usize)>,
}

impl<'a> Numbers<'a> {
    fn of(shared: &'a Shared, console: Option<&'a Console>) -> Numbers<'a> {
        Numbers {
            items: &shared.responder.items,
            counts: &shared.places.counts,
            open: shared.places.open(),
            most: shared.places.most,
            console: console.map(Console::numbers),
        }
    }
}

/// One more.
fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// How many connections may be open, and those that are.
pub struct Places {
    /// [`Limits::max_connections`].
    most: usize,
    /// [`Limits::max_connections_per_client`].
    most_of_a_client: usize,
    /// Connections open, the ones still in their handshake too.
    connections: AtomicUsize,
    counts: Counts,
    /// Connections open of each client.
    of_client: Mutex<HashMap<String, usize>>,
    /// Connections of each [`machine`] that are still in their handshake.
    handshakes: Mutex<HashMap<IpAddr, usize>>,
}

impl Places {
    fn new(limits: &Limits) -> Places {
        Places {
            most: limits.max_connections,
            most_of_a_client: limits.max_connections_per_client,
            connections: AtomicUsize::new(0),
            counts: Counts::default(),
            of_client: Mutex::default(),
            handshakes: Mutex::default(),
        }
    }

    /// The most there may be.
    pub fn most(&self) -> usize {
        self.most
    }

    /// How many are open now.
    pub fn open(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// How many were let in and closed since the door opened.
    pub fn counts(&self) -> &Counts {
        &self.counts
    }
}

/// What every connection has of the door.
struct Shared {
    limits: Limits,
    balancers: Vec<balancer::Network>,
    /// Who may come in, and the connections that did. Under one lock: when
    /// the clients are others, no connection is let in by the old ones and
    /// missed by the look at those that are open.
    inside: Mutex<Inside>,
    responder: request::Responder,
    /// Those of the two doors of KMIP together.
    places: Places,
    /// Requests being answered.
    answering: AtomicUsize,
    /// Set when the server stops: no request is answered from then on.
    stopping: AtomicBool,
}

impl Shared {
    /// The places a connection by this door is one of.
    fn places_of<'a>(&'a self, by: &'a By) -> &'a Places {
        match by {
            By::Tls | By::Https => &self.places,
            By::Console(console) => &console.places,
        }
    }

    /// The client of the user made by KMIP this certificate is a credential
    /// of. The catalogue is asked with no lock taken, and only about one that
    /// is neither enrolled nor denied.
    fn made(&self, certificate: &[u8]) -> Option<String> {
        let known = Arc::clone(&locked(&self.inside).known);
        let clients = known.clients.making_users();
        let (found, _) = known.clients.of_certificate(certificate, None);
        if clients.is_empty() || found.err() != Some(clients::NOT_ENROLLED) {
            return None;
        }
        let who = Who::Certificate(&openssl::sha::sha256(certificate));
        let user = self.responder.operations.made_user(&clients, &who);
        // The catalogue failed, which the core said in the log: of nobody.
        user.ok().flatten().map(|user| user.client)
    }
}

/// The clients, and their connections.
struct Inside {
    known: Arc<Known>,
    open: HashMap<u64, Open>,
    /// How many there were: the number of the next one.
    count: u64,
}

/// Who may come in, and what each may do: what is replaced whole when the
/// configuration is read again.
pub(crate) struct Known {
    pub(crate) clients: Clients,
    pub(crate) permissions: Box<dyn Permissions>,
}

/// A connection of a client.
struct Open {
    /// Its certificate, in DER.
    certificate: Vec<u8>,
    client: String,
    /// The tenant of that client, when it came.
    tenant: String,
    /// The client of the user made by KMIP its certificate is of, if it is.
    made: Option<String>,
    peer: String,
    /// Whether it is of the console.
    console: bool,
    closer: Closer,
}

/// The settings of a listener: the TLS, the limits and the times of every door.
fn listen(settings: &Settings) -> ListenerConfig {
    let limits = &settings.limits;
    // Of TLS 1.2, the cipher suites `kmipkit` chooses.
    let config = ListenerConfig::new()
        .identity_files(&settings.certificate_file, &settings.key_file)
        .ca_file(&settings.client_ca_file)
        .limits(sizes(limits))
        .handshake_timeout(Some(limits.handshake_timeout))
        .timeout(Some(limits.idle_timeout))
        // How often `run` looks at whether to stop.
        .accept_timeout(Some(Duration::from_millis(50)))
        .minimum_version(settings.minimum_tls);
    match settings.tls13_suites.is_empty() {
        true => config,
        false => config.cipher_suites(settings.tls13_suites.join(":")),
    }
}

/// The largest request, and its deepest nesting.
fn sizes(limits: &Limits) -> kmipkit::ttlv::Limits {
    let mut sizes = kmipkit::ttlv::Limits::default();
    sizes.max_message_size = limits.max_request_bytes;
    sizes.max_depth = limits.max_depth;
    sizes
}

impl Door {
    /// Starts listening. `operations` performs what the door does not:
    /// the [core](crate::core::Core), or [`NoOperations`] in a test. *Query*
    /// answers `vendor` as the *Vendor Identification*, and `information`.
    pub fn open(
        settings: &Settings,
        (vendor, information): (&str, ServerInformation),
        clients: Clients,
        permissions: Box<dyn Permissions>,
        operations: Box<dyn Operations>,
    ) -> Result<Door, String> {
        let limits = settings.limits.clone();
        let config = listen(settings);
        let listen = |address: &str, config: &ListenerConfig| {
            Listener::bind(address, config)
                .map_err(|error| format!("cannot listen on {address}: {error}"))
        };
        let listener = listen(&settings.address, &config)?;
        let https = settings.https.as_ref().map(|https| {
            let mut naming = Naming::default();
            // INTEROP (2026-12-27, Cosmian KMS and others): with the setting,
            // a name that differs from KMIP's in underscores or in upper and lower
            // case and a hexadecimal number shorter than its width are read, because such servers and
            // their clients write them. The Profiles define neither (2.1,
            // section 5.4.1.1). What is written does not change.
            naming.strict_reading = !https.accept_other_forms;
            let config = config.clone().https_path(&https.path).naming(naming);
            let config = config.hand_over_unreadable(true);
            listen(&https.address, &config)
        });
        let https = https.transpose()?;
        let mut run = [0; 8];
        openssl::rand::rand_bytes(&mut run).map_err(|error| error.to_string())?;
        let responder = request::Responder {
            limits: sizes(&limits),
            max_batch_items: limits.max_batch_items,
            max_response_bytes: limits.max_response_bytes,
            guard: passwords::Guard::new(limits.password_failures, limits.password_longest_wait)?,
            tickets: tickets::Tickets::new(limits.ticket_longest, limits.tickets_per_user),
            basic_suite: settings.basic_suite(),
            https: settings.https.is_some(),
            vendor: vendor.to_owned(),
            information,
            operations,
            run: u64::from_be_bytes(run),
            answered: AtomicU64::new(1),
            items: request::items(),
        };
        let shared = Shared {
            places: Places::new(&limits),
            limits,
            balancers: settings.balancers.clone(),
            inside: Mutex::new(Inside {
                known: Arc::new(Known {
                    clients,
                    permissions,
                }),
                open: HashMap::new(),
                count: 0,
            }),
            responder,
            answering: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
        };
        Ok(Door {
            listener,
            https,
            console: None,
            shared: Arc::new(shared),
        })
    }

    /// The address the door listens on: the port, when the settings said 0.
    pub fn address(&self) -> Result<SocketAddr, String> {
        self.listener.local_addr().map_err(|e| e.to_string())
    }

    /// The address of the door over HTTPS, if there is one.
    pub fn https_address(&self) -> Result<Option<SocketAddr>, String> {
        let address = self.https.as_ref().map(Listener::local_addr).transpose();
        address.map_err(|e| e.to_string())
    }

    /// How many connections of KMIP are open now.
    pub fn connections(&self) -> usize {
        self.shared.places.open()
    }

    /// How many connections it let in and closed since it opened.
    pub fn counts(&self) -> &Counts {
        &self.shared.places.counts
    }

    /// What it has counted and has now.
    pub fn numbers(&self) -> Numbers<'_> {
        let console = self.console.as_ref();
        Numbers::of(&self.shared, console.map(|(_, console)| &**console))
    }

    /// The tenant of the client called so, if there is one, as the file was last
    /// read.
    pub fn tenant_of(&self, client: &str) -> Option<String> {
        let known = Arc::clone(&locked(&self.shared.inside).known);
        let clients = &known.clients;
        clients
            .has_client(client)
            .then(|| clients.tenant_of(client).to_owned())
    }

    /// The clients of a tenant, as the file was last read.
    pub fn in_tenant(&self, tenant: &str) -> Vec<String> {
        let known = Arc::clone(&locked(&self.shared.inside).known);
        let clients = known.clients.in_tenant(tenant).into_iter();
        clients.map(str::to_owned).collect()
    }

    /// Replaces the clients and what each may do. A connection whose
    /// certificate is no longer of the same client, or whose client is of
    /// another tenant, is closed: a request it is
    /// waiting for ends, and its answer is not sent. Returns how many were.
    pub fn replace(&self, clients: Clients, permissions: Box<dyn Permissions>) -> usize {
        let mut inside = locked(&self.shared.inside);
        inside.known = Arc::new(Known {
            clients,
            permissions,
        });
        let Inside { known, open, .. } = &mut *inside;
        let before = open.len();
        open.retain(|_, connection| {
            let (found, fingerprint) = known
                .clients
                .of_certificate(&connection.certificate, connection.made.as_deref());
            let why = match found {
                Ok(client) if client.name != connection.client => "is of another client now",
                Ok(client)
                    if connection.console && known.clients.console(&client.name).is_none() =>
                {
                    clients::NO_CONSOLE
                }
                Ok(client) if known.clients.tenant_of(&client.name) != connection.tenant => {
                    "is of a client of another tenant now"
                }
                Ok(_) => return true,
                Err(why) => why,
            };
            let (peer, client) = (&connection.peer, &connection.client);
            let of = of_tenant(&connection.tenant);
            log::warn!(
                "{peer}: {client:?}{of}: its certificate, SHA-256 {fingerprint}, {why}: closed"
            );
            connection.closer.close();
            false
        });
        before - open.len()
    }

    /// Serves clients until `stop` is set. Then it accepts no connection
    /// and answers no new request, waits for the requests being answered and
    /// for the last lines of the console, for [`Limits::shutdown_timeout`] at
    /// most, and returns: the program ends, and the connections with it.
    pub fn run(&self, stop: &AtomicBool) {
        // Not in the scope, which waits for all it has: a catalogue that does
        // not answer would keep the server from stopping.
        let tends = self.console.as_ref().map(|(_, console)| {
            let (console, shared) = (Arc::clone(console), Arc::clone(&self.shared));
            std::thread::spawn(move || console.tend(&shared))
        });
        std::thread::scope(|scope| {
            if let Some(https) = &self.https {
                scope.spawn(|| self.accept(https, &By::Https, stop));
            }
            if let Some((listener, console)) = &self.console {
                scope.spawn(|| self.accept(listener, &By::Console(Arc::clone(console)), stop));
            }
            self.accept(&self.listener, &By::Tls, stop);
            // Before anything is waited for.
            self.shared.stopping.store(true, Ordering::SeqCst);
        });
        let until = Instant::now() + self.shared.limits.shutdown_timeout;
        let answering = || self.shared.answering.load(Ordering::SeqCst);
        let tending = || tends.as_ref().is_some_and(|tends| !tends.is_finished());
        while (answering() > 0 || tending()) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        let left = answering();
        if left > 0 {
            log::warn!("stopping with {left} requests not answered in time");
        }
        if let Some((_, console)) = self.console.as_ref().filter(|_| tending()) {
            console.stops_without_its_lines(&self.shared);
        }
    }

    /// Accepts connections until `stop` is set.
    fn accept(&self, listener: &Listener, by: &By, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            match listener.incoming() {
                Ok(incoming) => self.admit(incoming, by.clone()),
                Err(error) if is_accept_timeout(&error) => {}
                Err(error) => {
                    // Out of file descriptors, for one: wait for some.
                    count(&self.shared.places_of(by).counts.system);
                    log::warn!("a connection could not be accepted: {error}");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
        listener.close();
    }

    /// Gives a connection its thread, if there is room for one more.
    fn admit(&self, incoming: Incoming, by: By) {
        let places = self.shared.places_of(&by);
        let most = places.most;
        let mut place = Place {
            shared: Arc::clone(&self.shared),
            client: None,
            handshake: None,
            open: None,
            by: by.clone(),
        };
        // Counted before it is compared: two cannot take the last place.
        if places.connections.fetch_add(1, Ordering::SeqCst) >= most {
            count(&places.counts.too_many);
            log::warn!("{most} connections are open: one more was closed");
            return;
        }
        // shortcut: several machines together still take every place, until
        // their handshakes time out. With an `Incoming::closer()` in
        // `kmipkit` the oldest handshake could be closed for the new one.
        let peer = incoming.peer_addr();
        let is_balancer = |peer: SocketAddr| {
            let mut balancers = self.shared.balancers.iter();
            balancers.any(|one| one.has(peer.ip()))
        };
        // Of a balancer it is not known yet whose handshake it is.
        let balancer = peer.filter(|peer| is_balancer(*peer));
        if balancer.is_none() && !place.handshake_begins(peer) {
            return;
        }
        let serve = move || place.serve(incoming, balancer);
        if let Err(error) = std::thread::Builder::new().name("door".into()).spawn(serve) {
            count(&places.counts.system);
            log::warn!("no thread for a connection, which was closed: {error}");
        }
    }
}

/// The place of a connection among those the limits allow. Dropping it
/// gives the place back, however the thread of the connection ends.
struct Place {
    shared: Arc<Shared>,
    /// The client, once known and counted.
    client: Option<String>,
    /// Whose handshake it is, while it is one and counted.
    handshake: Option<IpAddr>,
    /// Its number among the connections of [`Inside`].
    open: Option<u64>,
    by: By,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.handshake_is_over();
        if let Some(open) = self.open {
            locked(&self.shared.inside).open.remove(&open);
        }
        if let Some(client) = &self.client {
            let mut of_client = locked(&self.places().of_client);
            if let Some(count) = of_client.get_mut(client) {
                *count -= 1;
            }
        }
        // The last: what is not counted has nothing left here.
        self.places().connections.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A count, also if a thread panicked while it counted.
fn locked<T>(count: &Mutex<T>) -> MutexGuard<'_, T> {
    count.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The address a machine is counted by: an IPv4 address, however it is
/// written, or the /64 of an IPv6 one, which one machine has whole.
fn machine(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() & (!0 << 64)).into(),
        address => address,
    }
}

impl Place {
    /// Those it is one of.
    fn places(&self) -> &Places {
        self.shared.places_of(&self.by)
    }

    /// Counts the handshake of this machine, unless it has too many.
    fn handshake_begins(&mut self, peer: Option<SocketAddr>) -> bool {
        let Some(peer) = peer else {
            return true;
        };
        let from = machine(peer.ip());
        let places = self.places();
        let most = places.most.div_ceil(2);
        let mut handshakes = locked(&places.handshakes);
        let open = handshakes.entry(from).or_default();
        if *open >= most {
            count(&places.counts.too_many_handshakes);
            log::warn!("{peer}: {most} handshakes of {from} are open: one more was closed");
            return false;
        }
        *open += 1;
        drop(handshakes);
        self.handshake = Some(from);
        true
    }

    /// Who connected to the balancer, as its header says, or `None` if there
    /// is nobody to attend.
    fn behind(&mut self, balancer: SocketAddr, incoming: &Incoming) -> Option<SocketAddr> {
        let counts = &self.places().counts;
        let limit = self.shared.limits.handshake_timeout;
        let address = match balancer::read_within(incoming.stream(), limit) {
            Ok(balancer::Said::Client(address)) => address,
            // To see whether the server is there: it goes on as itself.
            Ok(balancer::Said::Balancer) => balancer,
            Ok(balancer::Said::Nothing) => {
                count(&counts.silent);
                log::debug!("{balancer}: a balancer that said nothing");
                return None;
            }
            Err(why) => {
                count(&counts.no_header);
                log::warn!("{balancer}: a balancer, and {why}: closed");
                return None;
            }
        };
        self.handshake_begins(Some(address)).then_some(address)
    }

    fn handshake_is_over(&mut self) {
        let Some(from) = self.handshake.take() else {
            return;
        };
        let mut handshakes = locked(&self.places().handshakes);
        if let Some(count) = handshakes.get_mut(&from) {
            *count -= 1;
            // Anybody can add an address: none stays that has nothing.
            if *count == 0 {
                handshakes.remove(&from);
            }
        }
    }

    /// The life of a connection, on its thread.
    fn serve(mut self, incoming: Incoming, balancer: Option<SocketAddr>) {
        let (shared, by) = (Arc::clone(&self.shared), self.by.clone());
        let places = shared.places_of(&by);
        let console = match &by {
            By::Console(console) => Some(console),
            By::Tls | By::Https => None,
        };
        let mut address = incoming.peer_addr();
        if let Some(balancer) = balancer {
            address = self.behind(balancer, &incoming);
            if address.is_none() {
                return;
            }
        }
        let mut peer =
            address.map_or_else(|| "an unknown address".to_owned(), |peer| peer.to_string());
        if let Some(balancer) = balancer.filter(|balancer| address != Some(*balancer)) {
            peer = format!("{peer} through {balancer}");
        }
        // A certificate no authority of the listener signed, or one that
        // has expired, ends here.
        let mut connection = match incoming.handshake() {
            Ok(connection) => connection,
            Err(error) => {
                // One from this machine that says nothing is a probe of its
                // health, every few seconds: not worth a line each. And so is
                // one of a balancer itself, however it ends.
                let of_balancer = balancer.is_some() && balancer == address;
                let silent = of_balancer || says_nothing(&error);
                count(match silent {
                    true => &places.counts.silent,
                    false => &places.counts.tls,
                });
                let here = |peer: SocketAddr| peer.ip().to_canonical().is_loopback();
                let probe = of_balancer || silent && address.is_some_and(here);
                let level = if probe {
                    log::Level::Debug
                } else {
                    log::Level::Info
                };
                return log::log!(level, "{peer}: {error}");
            }
        };
        self.handshake_is_over();
        let certificate = connection.peer_certificate().unwrap_or_default();
        let read = X509::from_der(&certificate);
        // A user made by KMIP can do less than its client, and has no console.
        let made = match console {
            None => shared.made(&certificate),
            Some(_) => None,
        };
        // From here on the connection is of that user and of nobody else.
        let of_user = made.is_some().then(|| openssl::sha::sha256(&certificate));
        // The client and its tenant, for the log.
        let who;
        let (identity, fingerprint, number) = {
            let mut inside = locked(&shared.inside);
            let clients = &inside.known.clients;
            let (found, fingerprint) = clients.of_certificate(&certificate, made.as_deref());
            let found = found.and_then(|client| match console {
                Some(_) if clients.console(&client.name).is_none() => Err(clients::NO_CONSOLE),
                _ => Ok(client),
            });
            let identity = match found {
                Ok(identity) => identity,
                Err(why) => {
                    drop(inside);
                    count(match why {
                        clients::DENIED => &places.counts.denied,
                        clients::NO_CONSOLE => &places.counts.no_console,
                        _ => &places.counts.not_enrolled,
                    });
                    // Nothing is read from it, and nothing is said to it.
                    log::warn!("{peer}: its certificate, SHA-256 {fingerprint}, {why}: closed");
                    return;
                }
            };
            let tenant = clients.tenant_of(&identity.name).to_owned();
            who = format!("{:?}{}", identity.name, of_tenant(&tenant));
            let number = inside.count;
            inside.count += 1;
            let open = Open {
                certificate: certificate.clone(),
                client: identity.name.clone(),
                tenant,
                made,
                peer: peer.clone(),
                console: console.is_some(),
                closer: connection.closer(),
            };
            inside.open.insert(number, open);
            (identity, fingerprint, number)
        };
        self.open = Some(number);
        let client = identity.name.as_str();
        {
            let most = places.most_of_a_client;
            let mut of_client = locked(&places.of_client);
            let open = of_client.entry(client.to_owned()).or_default();
            if *open >= most {
                count(&places.counts.too_many_of_the_client);
                log::warn!("{peer}: {who} has {most} connections open: one more was closed");
                return;
            }
            *open += 1;
            self.client = Some(client.to_owned());
        }
        count(&places.counts.accepted);
        let over = match by {
            By::Tls => "",
            By::Https => " over HTTPS",
            By::Console(_) => " to the console",
        };
        log::debug!("{peer}: {who} connected{over}, certificate SHA-256 {fingerprint}");
        // A request that had arrived when its certificate was denied is not
        // performed.
        let known = || {
            let inside = locked(&shared.inside);
            let is_open = inside.open.contains_key(&number);
            is_open.then(|| Arc::clone(&inside.known))
        };
        // The handshake looked at its dates once, and a connection may stay
        // open for months.
        let is_valid = || read.as_deref().is_ok_and(is_still_valid);
        if let Some(console) = console {
            let whose = (&identity, &*certificate);
            let end = (&*peer, address);
            console.serve(&shared, &mut connection, whose, end, known, is_valid);
            return log::debug!("{peer}: {client:?} left the console");
        }
        let mut session = request::Session::new(address.map(|peer| machine(peer.ip())), of_user);
        loop {
            let request = match connection.receive() {
                Ok(Some(request)) => Secret::new(request),
                Ok(None) => break,
                Err(Transport::Framing(error)) => {
                    log::info!("{peer}: {who} sent what is not a request: {error}");
                    let _ = connection.reply(&shared.responder.refuse_unread(&error));
                    break;
                }
                // A JSON or an XML that is no request. It was read whole, so
                // the connection goes on. The log has where in it, and only
                // the client that wrote it, what.
                Err(Transport::DecodeText { error, .. }) => {
                    let (path, encoding) = (&error.path, connection.encoding());
                    log::info!(
                        "{peer}: {who} sent {encoding:?} that is not a request: at {path:?}"
                    );
                    if let Err(error) = connection.reply(&shared.responder.refuse_text(&error)) {
                        break log::debug!("{peer}: {who}: {error}");
                    }
                    continue;
                }
                // Its text quotes what was read, which may be the rest of
                // a message with a key in it.
                Err(Transport::Http(_)) => {
                    break log::info!("{peer}: {who} sent what is not a request of HTTP");
                }
                // Silence for too long, or a connection cut.
                Err(error) => break log::debug!("{peer}: {who}: {error}"),
            };
            let answering = Answering::start(&shared);
            if shared.stopping.load(Ordering::SeqCst) {
                break;
            }
            let Some(now) = known() else { break };
            if !is_valid() {
                break log::warn!("{peer}: {who}: its certificate has expired: closed");
            }
            session.door = way(matches!(by, By::Https), connection.encoding());
            let response = shared
                .responder
                .respond(&now, &identity, &mut session, &request);
            if let Err(error) = reply(&mut connection, &shared.responder, &response) {
                break log::debug!("{peer}: {who}: {error}");
            }
            drop(answering);
            let Some(turned) = session.turned.take() else {
                continue;
            };
            log::info!("{peer}: {who} listens");
            // Often enough for the other end, whose patience may be as long.
            let beat = shared.limits.idle_timeout / 3;
            // It makes no other request: its certificate is looked at here.
            let goes_on = || is_valid() && !shared.stopping.load(Ordering::SeqCst);
            let known = || known().filter(|_| goes_on());
            let responder = &shared.responder;
            if let Err(why) = turned.serve(responder, &mut connection, &identity, beat, known) {
                break log::info!("{peer}: {who} listens no more: {why}");
            }
        }
        log::debug!("{peer}: {who} is gone");
    }
}

/// How a request in this encoding came.
fn way(https: bool, encoding: Encoding) -> Way {
    match (https, encoding) {
        (false, _) => Way::TlsTtlv,
        (true, Encoding::Json) => Way::HttpsJson,
        (true, Encoding::Xml) => Way::HttpsXml,
        (true, _) => Way::HttpsTtlv,
    }
}

/// Sends an answer, or says that the encoding cannot write it: a name with a
/// control character has no way to be written in XML.
fn reply(
    connection: &mut impl kmipkit::transport::Responder,
    responder: &request::Responder,
    answer: &[u8],
) -> Result<(), Transport> {
    match connection.reply(answer) {
        Err(Transport::Encoding(_)) => connection.reply(&responder.refuse_unwritable()),
        sent => sent,
    }
}

/// Whether the last day of a certificate has not come. If the clock cannot be
/// read, it has.
fn is_still_valid(certificate: &X509Ref) -> bool {
    Asn1Time::days_from_now(0).is_ok_and(|now| certificate.not_after() > now)
}

/// Whether a handshake failed because the other end closed the connection
/// before it had said a word. The listener of `kmipkit` tells it in its text
/// alone; were the text another, such a connection would have its line.
fn says_nothing(error: &Transport) -> bool {
    matches!(error, Transport::Handshake(why) if why.contains("unexpected EOF"))
}

/// A request being answered: what a server that stops waits for.
struct Answering<'a>(&'a Shared);

impl<'a> Answering<'a> {
    fn start(shared: &'a Shared) -> Answering<'a> {
        shared.answering.fetch_add(1, Ordering::SeqCst);
        Answering(shared)
    }
}

impl Drop for Answering<'_> {
    fn drop(&mut self) {
        self.0.answering.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_is_its_ipv4_address_or_its_ipv6_network() {
        let machine = |text: &str| machine(text.parse().unwrap()).to_string();
        assert_eq!(machine("192.0.2.7"), "192.0.2.7");
        assert_eq!(machine("::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(machine("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
        assert_eq!(machine("2001:db8:1:2:ffff::1"), "2001:db8:1:2::");
        assert_ne!(machine("2001:db8:1:3::1"), "2001:db8:1:2::");
    }
}
