//! The door over TLS, on this machine: who gets in, the limits, a panic,
//! and stopping. What a request is answered is tested without a
//! connection, in `src/door/request/tests.rs`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::{
    RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::operations::{
    Payload, QueryResponse, ServerInformation, SetEndpointRoleRequest,
};
use kmipkit::spec::{
    BatchErrorContinuationOption, EndpointRole, Enumeration, InteropFunction, Operation,
    QueryFunction, ResultReason, Tag,
};
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::{TlsConfig, TlsVersion};
use kmipkit::ttlv::{self, Ttlv};
use kmipkit::{Client, Error, Version};
use kmipkit_server_core::door::testing::{Authority, Identity};
use kmipkit_server_core::door::{
    Call, Clients, Door, Enrolment, Https, Limits, NoOperations, Operations, PasswordHash, Refusal,
    SUITES, Settings, Way, WrittenPermissions,
};
use kmipkit_server_core::store::Changes;
use openssl::ssl::SslStream;

mod http;
use http::{exchange_http, post, read_http, reading, written};

const ENCODINGS: [Encoding; 3] = [Encoding::Ttlv, Encoding::Json, Encoding::Xml];

/// A door on a port of this machine, with its authorities and clients.
///
/// - `lab` is enrolled by the fingerprint of its certificate, and may ask
///   for every operation.
/// - `app` is enrolled by issuer and subject, and may ask for *Query*.
/// - `late` is enrolled by the fingerprint of a certificate that expired.
/// - `other` is a second authority the listener accepts, and `stranger` a
///   third it does not.
struct Lab {
    door: Arc<Door>,
    stop: Arc<AtomicBool>,
    running: Option<JoinHandle<()>>,
    port: u16,
    /// Of the door over HTTPS, which is open in every lab.
    https: u16,
    authority: Authority,
    other: Authority,
    stranger: Authority,
    lab: Identity,
    app: Identity,
    late: Identity,
}

/// Operations that are not the door's: `Create` takes the time it is told
/// and `Destroy` panics.
struct Slow(Duration);

impl Operations for Slow {
    fn list(&self) -> &[Operation] {
        &[Operation::Create, Operation::Destroy]
    }

    fn perform(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        if call.item.operation == Operation::Destroy {
            panic!("a fault of the server, on purpose");
        }
        std::thread::sleep(self.0);
        Ok(Vec::new())
    }
}

impl Lab {
    fn start(limits: Limits) -> Lab {
        Lab::start_with(limits, Box::new(NoOperations))
    }

    fn start_with(limits: Limits, operations: Box<dyn Operations>) -> Lab {
        Lab::start_at("127.0.0.1:0", limits, operations)
    }

    fn start_at(address: &str, limits: Limits, operations: Box<dyn Operations>) -> Lab {
        Lab::start_behind(&[], address, limits, operations)
    }

    /// The same, with these balancers.
    fn start_behind(
        balancers: &[&str],
        address: &str,
        limits: Limits,
        operations: Box<dyn Operations>,
    ) -> Lab {
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let number = NUMBER.fetch_add(1, Ordering::SeqCst);
        let folder = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("door-{}-{number}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();

        let authority = Authority::new("the authority");
        // The same name as the first, and another key.
        let other = Authority::new("the authority");
        let stranger = Authority::new("a stranger");
        let (lab, app) = (authority.issue("lab"), authority.issue("app"));
        // Expired two days ago.
        let late = authority.issue_for("late", (-3, -2));
        let authorities = [authority.pem(), other.pem()].concat();
        std::fs::write(folder.join("ca.pem"), &authorities).unwrap();
        let (certificate_file, key_file) = authority.issue("the server").write(&folder, "server");

        let mut clients = Clients::default();
        clients.enrol("lab", Enrolment::fingerprint(&lab.fingerprint()).unwrap());
        clients.enrol("late", Enrolment::fingerprint(&late.fingerprint()).unwrap());
        let like = Enrolment::issuer_and_subject_of(&app.certificate_pem(), &authorities);
        clients.enrol("app", like.unwrap());
        let mut permissions = WrittenPermissions::default();
        let all: Vec<_> = Operation::ENTRIES.iter().map(|e| e.item).collect();
        permissions.allow("lab", all.clone());
        permissions.allow("late", all);
        permissions.allow("app", vec![Operation::Query]);

        let settings = Settings {
            address: address.to_owned(),
            certificate_file,
            key_file,
            client_ca_file: folder.join("ca.pem"),
            https: Some(Https {
                address: "127.0.0.1:0".to_owned(),
                path: "/kmip".to_owned(),
                accept_other_forms: false,
            }),
            minimum_tls: TlsVersion::Tls12,
            balancers: balancers.iter().map(|one| one.parse().unwrap()).collect(),
            tls13_suites: Vec::new(),
            limits,
        };
        let known_as = ("KMIPKit", ServerInformation::default());
        let door = Door::open(
            &settings,
            known_as,
            clients,
            Box::new(permissions),
            operations,
        )
        .unwrap();
        let door = Arc::new(door);
        let port = door.address().unwrap().port();
        let https = door.https_address().unwrap().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let running = {
            let (door, stop) = (Arc::clone(&door), Arc::clone(&stop));
            Some(std::thread::spawn(move || door.run(&stop)))
        };
        // The listener has read its files: nothing is left behind.
        std::fs::remove_dir_all(&folder).unwrap();
        Lab {
            door,
            stop,
            running,
            port,
            https,
            authority,
            other,
            stranger,
            lab,
            app,
            late,
        }
    }

    /// A client of the library, speaking `version`.
    fn client(&self, identity: &Identity, version: Version) -> Result<Client, Error> {
        let tls = TlsConfig::new()
            .ca_pem(self.authority.pem())
            .identity_pem(identity.certificate_pem(), identity.key_pem());
        let client = Client::builder("127.0.0.1").port(self.port).tls(tls);
        client.version(version).connect()
    }

    /// A TLS connection with nothing of KMIP on it, or why there is none.
    fn connect(&self, identity: &Identity) -> Result<SslStream<TcpStream>, String> {
        self.connect_to(("127.0.0.1", self.port), identity)
    }

    /// The same, to the door over HTTPS.
    fn connect_https(&self, identity: &Identity) -> SslStream<TcpStream> {
        let to = ("127.0.0.1", self.https);
        self.connect_to(to, identity).unwrap()
    }

    /// The same, to this address of this machine, and from it.
    fn connect_to(
        &self,
        address: (&str, u16),
        identity: &Identity,
    ) -> Result<SslStream<TcpStream>, String> {
        http::connect(address, &self.authority, identity)
    }

    /// Whether the door answers a request of this certificate. A client
    /// that is refused may learn it at the handshake or after it, as TLS
    /// 1.3 has it; either way it reads nothing.
    fn answers(&self, identity: &Identity) -> bool {
        let Ok(mut connection) = self.connect(identity) else {
            return false;
        };
        exchange(&mut connection, &request(Operation::Query)).is_some()
    }

    /// Waits until the door has this many connections open.
    fn has_connections(&self, count: usize) {
        let until = Instant::now() + Duration::from_secs(20);
        while self.door.connections() != count {
            assert!(
                Instant::now() < until,
                "{} are open",
                self.door.connections()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Stops the door, and says how long it took to stop.
    fn stop(&mut self) -> Duration {
        let started = Instant::now();
        self.stop.store(true, Ordering::SeqCst);
        if let Some(running) = self.running.take() {
            running.join().unwrap();
        }
        started.elapsed()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.stop();
    }
}

fn request(operation: Operation) -> Vec<u8> {
    let item = RequestBatchItem::new(operation, Vec::new());
    let request = RequestMessage::new(Version::V2_1, vec![item]);
    ttlv::encode(&request.encode().unwrap()).unwrap()
}

/// Sends bytes, and reads one response if there is one.
fn exchange(connection: &mut SslStream<TcpStream>, request: &[u8]) -> Option<ResponseMessage> {
    connection.write_all(request).ok()?;
    read(connection)
}

fn read(connection: &mut SslStream<TcpStream>) -> Option<ResponseMessage> {
    let mut header = [0; 8];
    connection.read_exact(&mut header).ok()?;
    let length = ttlv::message_length(&header, &ttlv::Limits::default()).unwrap();
    let mut response = header.to_vec();
    response.resize(length, 0);
    connection.read_exact(&mut response[8..]).ok()?;
    Some(ResponseMessage::decode(&ttlv::decode(&response).unwrap()).unwrap())
}

/// Whether the door closed the connection: nothing more can be read.
fn is_closed(connection: &mut SslStream<TcpStream>) -> bool {
    !matches!(connection.read(&mut [0]), Ok(1))
}

fn reason(response: &ResponseMessage) -> Option<ResultReason> {
    response.batch_items[0]
        .result_reason
        .and_then(|r| r.known())
}

fn refused_with(result: Result<impl Sized, Error>) -> Option<ResultReason> {
    match result {
        Err(Error::Server { reason, .. }) => reason.and_then(|reason| reason.known()),
        Err(error) => panic!("{error}"),
        Ok(_) => None,
    }
}

fn short(limits: impl FnOnce(&mut Limits)) -> Limits {
    let mut all = Limits::default();
    limits(&mut all);
    all
}

#[test]
fn a_client_of_the_library_is_answered_in_each_version() {
    let lab = Lab::start(Limits::default());
    for version in Version::ALL {
        let mut client = lab.client(&lab.lab, version).unwrap();
        assert_eq!(client.version(), version);
        let versions = client.discover_versions().send().unwrap().protocol_versions;
        let versions: Vec<_> = versions.iter().map(ToString::to_string).collect();
        assert_eq!(versions, ["3.0", "2.1", "2.0"]);

        let functions = [QueryFunction::QueryOperations, QueryFunction::QueryObjects];
        let answer = client.query(functions).send().unwrap();
        let names: Vec<_> = answer.operations.iter().map(ToString::to_string).collect();
        let own = [
            "Discover Versions",
            "Query",
            "Interop",
            "Log",
            "Set Endpoint Role",
            "Ping",
            "Login",
            "Logout",
            "Get Constraints",
        ];
        let mut own = own.to_vec();
        if version == Version::V2_0 {
            own.retain(|name| !["Ping", "Get Constraints"].contains(name));
        }
        assert_eq!(names, own);
        assert!(answer.object_types.is_empty());

        let begin = client.interop(InteropFunction::Begin, "a test");
        begin.send().unwrap();
        client.log("a line of the client").send().unwrap();
        client
            .interop(InteropFunction::End, "a test")
            .send()
            .unwrap();

        // An operation the server does not perform, alone and in a batch
        // that goes on after it.
        let unsupported = Some(ResultReason::OperationNotSupported);
        assert_eq!(refused_with(client.create_aes_key(256).send()), unsupported);
        let create = client.create_aes_key(256).into_request();
        let log = client.log("a line").into_request();
        // A batch of log, create and log, with each option.
        let feature = Some(ResultReason::FeatureNotSupported);
        for (option, first) in [
            (BatchErrorContinuationOption::Continue, None),
            (BatchErrorContinuationOption::Stop, None),
            (BatchErrorContinuationOption::Undo, feature),
        ] {
            let mut batch = client.batch().on_error(option);
            let log_receipt = batch.add(&log).unwrap();
            let create_receipt = batch.add(&create).unwrap();
            let last_receipt = batch.add(&log).unwrap();
            let results = batch.send().unwrap();
            assert_eq!(refused_with(results.get(&log_receipt)), first);
            let second = refused_with(results.get(&create_receipt));
            assert_eq!(second, first.or(unsupported), "{option:?}");
            let last = results.get(&last_receipt);
            match option {
                // What follows the failure has no answer.
                BatchErrorContinuationOption::Stop => {
                    assert!(matches!(last, Err(error) if !matches!(error, Error::Server { .. })));
                }
                _ => assert_eq!(refused_with(last), first),
            }
        }
    }
    // A client that asks which version to speak is told, and speaks 3.0.
    let tls = TlsConfig::new()
        .ca_pem(lab.authority.pem())
        .identity_pem(lab.lab.certificate_pem(), lab.lab.key_pem());
    let client = Client::builder("127.0.0.1").port(lab.port).tls(tls);
    assert_eq!(client.connect().unwrap().version(), Version::V3_0);
}

#[test]
fn a_client_is_its_enrolled_certificate_and_nothing_it_says_of_itself() {
    let lab = Lab::start(Limits::default());
    // By fingerprint: that certificate, and not another with its name.
    assert!(lab.answers(&lab.lab));
    assert!(!lab.answers(&lab.authority.issue("lab")));
    // By issuer and subject: that certificate and one that renews it, with
    // another key.
    assert!(lab.answers(&lab.app));
    assert!(lab.answers(&lab.authority.issue("app")));
    // Not the same subject signed by another authority the listener
    // accepts, which was given the name of the first.
    assert!(!lab.answers(&lab.other.issue("app")));
    // A certificate of the right authority that is not enrolled, and one
    // of an authority the listener does not accept: nothing.
    assert!(!lab.answers(&lab.authority.issue("someone")));
    assert!(!lab.answers(&lab.stranger.issue("lab")));
    lab.has_connections(0);
}

#[test]
fn an_expired_certificate_gets_nothing_though_it_is_enrolled() {
    let lab = Lab::start(Limits::default());
    assert!(lab.answers(&lab.lab));
    assert!(!lab.answers(&lab.late));
    // Nor one that is not valid until tomorrow.
    assert!(!lab.answers(&lab.authority.issue_for("app", (1, 2))));
    lab.has_connections(0);
}

/// The dates are not looked at in the handshake alone.
#[test]
fn a_connection_ends_with_its_certificate() {
    let lab = Lab::start(Limits::default());
    // Enrolled by its subject, as `app` is.
    let short = lab.authority.issue_until("app", 4);
    let query = request(Operation::Query);
    let mut ends = lab.connect(&short).unwrap();
    let mut stays = lab.connect(&lab.app).unwrap();
    assert!(exchange(&mut ends, &query).is_some());
    std::thread::sleep(Duration::from_secs(5));
    assert!(exchange(&mut ends, &query).is_none());
    assert!(exchange(&mut stays, &query).is_some());
    lab.has_connections(1);
}

#[test]
fn a_client_without_a_permission_is_denied() {
    let lab = Lab::start(Limits::default());
    let mut app = lab.client(&lab.app, Version::V2_1).unwrap();
    app.query([QueryFunction::QueryOperations]).send().unwrap();
    let denied = Some(ResultReason::PermissionDenied);
    assert_eq!(refused_with(app.log("not written").send()), denied);
    assert_eq!(refused_with(app.create_aes_key(256).send()), denied);
}

#[test]
fn no_more_connections_than_the_limit_in_all() {
    let lab = Lab::start(short(|limits| limits.max_connections = 2));
    let mut first = lab.connect(&lab.lab).unwrap();
    let mut second = lab.connect(&lab.app).unwrap();
    assert!(exchange(&mut first, &request(Operation::Query)).is_some());
    assert!(exchange(&mut second, &request(Operation::Query)).is_some());
    // A third finds no place, whoever it is: it is closed before TLS.
    assert!(!lab.answers(&lab.lab));
    assert!(exchange(&mut first, &request(Operation::Query)).is_some());
    // A place given back is a place for another.
    drop(first);
    lab.has_connections(1);
    assert!(lab.answers(&lab.lab));
}

#[test]
fn one_machine_that_says_nothing_does_not_take_every_place() {
    let limits = short(|limits| {
        limits.max_connections = 8;
        limits.handshake_timeout = Duration::from_secs(60);
    });
    let lab = Lab::start_at("[::]:0", limits, Box::new(NoOperations));
    // They come from ::1, and the clients from 127.0.0.1.
    let silent = || TcpStream::connect(("::1", lab.port)).unwrap();
    let mut strangers: Vec<_> = (0..12).map(|_| silent()).collect();
    lab.has_connections(4);
    // The four that were too many are closed.
    for stranger in &mut strangers[4..] {
        assert!(!matches!(stranger.read(&mut [0]), Ok(1)));
    }
    assert!(lab.answers(&lab.lab));
    // A handshake that ended is no longer counted: more clients than the
    // half come from one address.
    lab.has_connections(4);
    drop(strangers);
    lab.has_connections(0);
    let clients: Vec<_> = (0..8).map(|_| lab.connect(&lab.lab).unwrap()).collect();
    lab.has_connections(8);
    drop(clients);
    lab.has_connections(0);
    // And a place of a handshake that failed is given back.
    let again: Vec<_> = (0..4).map(|_| silent()).collect();
    lab.has_connections(4);
    drop(again);
}

#[test]
fn no_more_connections_of_one_client_than_its_limit() {
    let lab = Lab::start(short(|limits| limits.max_connections_per_client = 1));
    let mut first = lab.connect(&lab.lab).unwrap();
    assert!(exchange(&mut first, &request(Operation::Query)).is_some());
    assert!(!lab.answers(&lab.lab));
    // Another client has its own count.
    assert!(lab.answers(&lab.app));
    drop(first);
    lab.has_connections(0);
    assert!(lab.answers(&lab.lab));
}

#[test]
fn a_request_larger_than_the_limit_is_refused_and_the_connection_closed() {
    let lab = Lab::start(short(|limits| limits.max_request_bytes = 4096));
    let mut connection = lab.connect(&lab.lab).unwrap();
    assert!(exchange(&mut connection, &request(Operation::Query)).is_some());
    // The start of a message that says it has a megabyte: the door does
    // not wait for it.
    let mut large = request(Operation::Query);
    large[4..8].copy_from_slice(&(1024 * 1024_u32).to_be_bytes());
    let response = exchange(&mut connection, &large[..8]).unwrap();
    assert_eq!(reason(&response), Some(ResultReason::ServerLimitExceeded));
    assert!(is_closed(&mut connection));
    lab.has_connections(0);
}

#[test]
fn noise_and_messages_cut_short_end_in_an_error_or_a_closed_connection() {
    let lab = Lab::start(Limits::default());
    // Noise where a message starts.
    let mut connection = lab.connect(&lab.lab).unwrap();
    let response = exchange(&mut connection, &[0xFF; 64]).unwrap();
    assert_eq!(reason(&response), Some(ResultReason::InvalidMessage));
    assert!(is_closed(&mut connection));
    // Noise inside a message of the right length: the connection stays.
    let mut connection = lab.connect(&lab.lab).unwrap();
    let mut noise = request(Operation::Query);
    noise[8..].fill(0xFF);
    let response = exchange(&mut connection, &noise).unwrap();
    assert_eq!(reason(&response), Some(ResultReason::InvalidMessage));
    assert!(exchange(&mut connection, &request(Operation::Query)).is_some());
    // A message cut by a client that goes away.
    let whole = request(Operation::Query);
    for length in [1, 8, whole.len() - 1] {
        let mut cut = lab.connect(&lab.lab).unwrap();
        cut.write_all(&whole[..length]).unwrap();
        cut.shutdown().ok();
    }
    lab.has_connections(1);
    assert!(exchange(&mut connection, &request(Operation::Query)).is_some());
    assert!(lab.answers(&lab.lab));
}

#[test]
fn a_handshake_that_takes_too_long_is_cut() {
    let lab = Lab::start(short(|limits| {
        limits.handshake_timeout = Duration::from_millis(300);
    }));
    // A connection that says nothing, and one that starts and stops.
    let mut silent = TcpStream::connect(("127.0.0.1", lab.port)).unwrap();
    let mut slow = TcpStream::connect(("127.0.0.1", lab.port)).unwrap();
    slow.write_all(&[0x16, 0x03, 0x01]).unwrap();
    lab.has_connections(2);
    let started = Instant::now();
    for connection in [&mut silent, &mut slow] {
        let wait = Some(Duration::from_secs(20));
        connection.set_read_timeout(wait).unwrap();
        assert!(!matches!(connection.read(&mut [0; 16]), Ok(16)));
    }
    assert!(started.elapsed() < Duration::from_secs(10));
    lab.has_connections(0);
}

#[test]
fn a_client_that_falls_silent_is_cut_between_requests_and_inside_one() {
    let lab = Lab::start(short(|limits| {
        limits.idle_timeout = Duration::from_millis(300);
    }));
    let mut idle = lab.connect(&lab.lab).unwrap();
    assert!(exchange(&mut idle, &request(Operation::Query)).is_some());
    let mut half = lab.connect(&lab.lab).unwrap();
    let whole = request(Operation::Query);
    half.write_all(&whole[..whole.len() / 2]).unwrap();
    lab.has_connections(2);
    let started = Instant::now();
    assert!(is_closed(&mut idle));
    assert!(is_closed(&mut half));
    assert!(started.elapsed() < Duration::from_secs(10));
    lab.has_connections(0);
}

#[test]
fn a_panic_in_a_connection_ends_that_connection_and_no_other() {
    let lab = Lab::start_with(Limits::default(), Box::new(Slow(Duration::ZERO)));
    let mut witness = lab.connect(&lab.lab).unwrap();
    let mut unlucky = lab.connect(&lab.lab).unwrap();
    assert!(exchange(&mut unlucky, &request(Operation::Query)).is_some());
    assert!(exchange(&mut unlucky, &request(Operation::Destroy)).is_none());
    // Its place is given back, the one that was open goes on, and a new
    // one is served.
    lab.has_connections(1);
    assert!(exchange(&mut witness, &request(Operation::Query)).is_some());
    assert!(lab.answers(&lab.lab));
}

#[test]
fn stopping_ends_what_is_being_answered_and_then_returns() {
    let slow = Slow(Duration::from_millis(600));
    let mut lab = Lab::start_with(Limits::default(), Box::new(slow));
    let mut idle = lab.connect(&lab.lab).unwrap();
    assert!(exchange(&mut idle, &request(Operation::Query)).is_some());
    let mut busy = lab.connect(&lab.lab).unwrap();
    busy.write_all(&request(Operation::Create)).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    // The request under way is answered; the connection with nothing under
    // way does not hold the server.
    let took = lab.stop();
    assert!(took >= Duration::from_millis(300), "{took:?}");
    assert!(took < Duration::from_secs(8), "{took:?}");
    assert_eq!(reason(&read(&mut busy).unwrap()), None);
    // No request is answered after it.
    assert!(exchange(&mut idle, &request(Operation::Query)).is_none());
}

#[test]
fn stopping_does_not_wait_longer_than_its_limit() {
    let limits = short(|limits| {
        limits.shutdown_timeout = Duration::from_millis(200);
    });
    let mut lab = Lab::start_with(limits, Box::new(Slow(Duration::from_secs(4))));
    let mut busy = lab.connect(&lab.lab).unwrap();
    busy.write_all(&request(Operation::Create)).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let took = lab.stop();
    assert!(took >= Duration::from_millis(200), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

/// The clients are others while the door is open: each connection of a
/// certificate that is no longer the same client is closed, and no other.
#[test]
fn a_certificate_that_is_denied_loses_its_connections() {
    let slow = Slow(Duration::from_millis(500));
    let lab = Lab::start_with(Limits::default(), Box::new(slow));
    let renewed = lab.authority.issue("app");
    let query = request(Operation::Query);
    let open = |identity: &Identity| {
        let mut connection = lab.connect(identity).unwrap();
        assert!(exchange(&mut connection, &query).is_some());
        connection
    };
    let (mut stays, mut denied) = (open(&lab.lab), open(&lab.app));
    let mut kept = open(&renewed);

    // The same clients, with one certificate of `app` denied, and less for
    // `lab` to do.
    let fingerprint = |of: &Identity| Enrolment::fingerprint(&of.fingerprint()).unwrap();
    let authorities = lab.authority.pem();
    let clients = |name: &str| {
        let mut clients = Clients::default();
        clients.enrol(name, fingerprint(&lab.lab));
        let like = Enrolment::issuer_and_subject_of(&lab.app.certificate_pem(), &authorities);
        clients.enrol("app", like.unwrap());
        clients.deny(fingerprint(&lab.app));
        clients
    };
    let may = |name: &str, operations: &[Operation]| {
        let mut permissions = WrittenPermissions::default();
        permissions.allow(name, operations.to_vec());
        permissions.allow("app", vec![Operation::Query]);
        Box::new(permissions)
    };
    let less = may("lab", &[Operation::Query, Operation::Create]);
    assert_eq!(lab.door.replace(clients("lab"), less), 1);
    assert!(is_closed(&mut denied));
    assert!(!lab.answers(&lab.app));
    assert!(exchange(&mut kept, &query).is_some());
    // The connection that stays has the new permissions.
    let answer = exchange(&mut stays, &request(Operation::Interop)).unwrap();
    assert_eq!(reason(&answer), Some(ResultReason::PermissionDenied));

    // A request being performed when its certificate becomes another client:
    // its answer is not sent.
    stays.write_all(&request(Operation::Create)).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    let same = may("another", &[Operation::Query]);
    assert_eq!(lab.door.replace(clients("another"), same), 1);
    assert!(read(&mut stays).is_none());
    assert!(lab.answers(&lab.lab));
    // And one that is no longer enrolled, once the one above has gone.
    lab.has_connections(1);
    let nobody = Box::new(WrittenPermissions::default());
    assert_eq!(lab.door.replace(Clients::default(), nobody), 1);
    assert!(is_closed(&mut kept));
    lab.has_connections(0);

    // The same client, that is of another tenant now: what it was at is of the
    // one before.
    let same = || may("lab", &[Operation::Query]);
    lab.door.replace(clients("lab"), same());
    let mut moved = lab.connect(&lab.lab).unwrap();
    assert!(exchange(&mut moved, &query).is_some());
    assert_eq!(lab.door.replace(clients("lab"), same()), 0);
    let mut elsewhere = clients("lab");
    elsewhere.put_in("lab", "acme");
    assert_eq!(lab.door.replace(elsewhere, same()), 1);
    assert!(is_closed(&mut moved));
    assert_eq!(lab.door.tenant_of("lab").as_deref(), Some("acme"));
    assert_eq!(lab.door.in_tenant("acme"), ["lab"]);
    assert_eq!(lab.door.tenant_of("nobody"), None);
}

/// Over a connection: the password is asked for with each request, and the
/// failures are of the address they come from.
#[test]
fn whoever_guesses_a_password_waits_at_its_address() {
    let limits = short(|limits| limits.password_failures = 1);
    let lab = Lab::start_at("[::]:0", limits, Box::new(NoOperations));
    one_guesses(&lab, |other| {
        let from = if other { "::1" } else { "127.0.0.1" };
        lab.connect_to((from, lab.port), &lab.lab).unwrap()
    });
}

/// `connect` opens a connection from an address, or from the other one.
fn one_guesses(lab: &Lab, connect: impl Fn(bool) -> SslStream<TcpStream>) {
    let mut clients = Clients::default();
    let fingerprint = Enrolment::fingerprint(&lab.lab.fingerprint());
    clients.enrol("lab", fingerprint.unwrap());
    let hash = PasswordHash::of("that of ana").unwrap();
    clients.add_user("lab", "ana", hash).unwrap();
    let mut permissions = WrittenPermissions::default();
    permissions.allow("lab", vec![Operation::Query]);
    lab.door.replace(clients, Box::new(permissions));

    let ask = |connection: &mut SslStream<TcpStream>, password: &str| {
        let item = RequestBatchItem::new(Operation::Query, Vec::new());
        let mut request = RequestMessage::new(Version::V2_1, vec![item]);
        request.header.credentials = vec![Credential::UsernameAndPassword {
            username: "ana".to_owned(),
            password: Some(password.into()),
        }];
        let request = ttlv::encode(&request.encode().unwrap()).unwrap();
        reason(&exchange(connection, &request).unwrap())
    };
    let refused = Some(ResultReason::AuthenticationNotSuccessful);
    let mut proven = connect(false);
    assert_eq!(ask(&mut proven, "that of ana"), None);
    let mut guesses = connect(false);
    // The second brings a wait of a second: the right one is not looked at.
    for password in ["wrong", "wrong", "that of ana"] {
        assert_eq!(ask(&mut guesses, password), refused);
    }
    // Not from another address, nor on the connection that had proved it.
    let mut elsewhere = connect(true);
    assert_eq!(ask(&mut elsewhere, "that of ana"), None);
    assert_eq!(ask(&mut proven, "that of ana"), None);
}

/// What a balancer sends first for a client of this address, as the
/// document of the PROXY protocol writes it.
fn header(client: [u8; 4]) -> Vec<u8> {
    let first = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c";
    let rest = [10, 0, 0, 5, 0xC0, 1, 0x16, 0x40];
    [&first[..], &client, &rest].concat()
}

/// The balancer is 127.0.0.1, which the door of IPv6 sees as an address of
/// its own, and who connects by itself is ::1.
#[test]
fn a_connection_of_a_balancer_begins_with_its_header() {
    let limits = short(|_| {});
    let lab = Lab::start_behind(&["127.0.0.1"], "[::]:0", limits, Box::new(NoOperations));
    let asks = |before: &[u8], from: &str| {
        let to = (from, lab.port);
        let connection = http::connect_after(before, to, &lab.authority, &lab.lab);
        connection.is_ok_and(|mut one| exchange(&mut one, &request(Operation::Query)).is_some())
    };
    let good = header([203, 0, 113, 7]);
    let itself = b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0";
    assert!(asks(&good, "127.0.0.1") && asks(itself, "127.0.0.1"));
    let count = |count: &std::sync::atomic::AtomicU64| count.load(Ordering::Relaxed);
    let counts = lab.door.counts();
    assert_eq!(count(&counts.no_header), 0);
    // It is not guessed whether there is one, nor is the first version read.
    let first = b"PROXY TCP4 203.0.113.7 10.0.0.5 49153 5696\r\n";
    assert!(!asks(&[], "127.0.0.1") && !asks(first, "127.0.0.1"));
    assert_eq!(count(&counts.no_header), 2);
    // Whoever is no balancer cannot say an address.
    assert!(asks(&[], "::1") && !asks(&good, "::1"));
    assert_eq!((count(&counts.no_header), count(&counts.tls)), (2, 1));
    // One that looks whether the server is there is no failure.
    let mut looks = TcpStream::connect(("127.0.0.1", lab.port)).unwrap();
    looks.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(looks.read(&mut [0]).unwrap(), 0);
    assert_eq!((count(&counts.no_header), count(&counts.silent)), (2, 1));
    // The door over HTTPS has the same balancers.
    let https = |before: &[u8]| {
        http::connect_after(before, ("127.0.0.1", lab.https), &lab.authority, &lab.lab)
    };
    let mut connection = https(&good).unwrap();
    let query = post("application/octet-stream", &request(Operation::Query));
    assert_eq!(exchange_http(&mut connection, &query).unwrap().0, 200);
    https(&[]).unwrap_err();
}

/// Two clients of one balancer are two addresses.
#[test]
fn behind_a_balancer_each_client_has_its_address() {
    let limits = short(|limits| {
        limits.password_failures = 1;
        limits.max_connections = 8;
        limits.handshake_timeout = Duration::from_secs(60);
    });
    let lab = Lab::start_behind(
        &["127.0.0.0/8"],
        "127.0.0.1:0",
        limits,
        Box::new(NoOperations),
    );
    let to = ("127.0.0.1", lab.port);
    // One opens many and says nothing: it has half of the places, and not
    // those of the other.
    let mut strangers = Vec::new();
    for number in 0..6 {
        let mut stranger = TcpStream::connect(to).unwrap();
        stranger.write_all(&header([203, 0, 113, 7])).unwrap();
        if number >= 4 {
            assert!(!matches!(stranger.read(&mut [0]), Ok(1)));
        }
        lab.has_connections(strangers.len().min(3) + 1);
        strangers.push(stranger);
    }
    let counts = lab.door.counts();
    assert_eq!(counts.too_many_handshakes.load(Ordering::Relaxed), 2);
    one_guesses(&lab, |other| {
        let client = [203, 0, 113, if other { 9 } else { 8 }];
        http::connect_after(&header(client), to, &lab.authority, &lab.lab).unwrap()
    });
}

/// However its bytes are spread, a header has the time of a handshake.
#[test]
fn a_header_that_takes_too_long_is_cut() {
    let limits = short(|limits| limits.handshake_timeout = Duration::from_millis(300));
    let lab = Lab::start_behind(
        &["127.0.0.1"],
        "127.0.0.1:0",
        limits,
        Box::new(NoOperations),
    );
    let mut slow = TcpStream::connect(("127.0.0.1", lab.port)).unwrap();
    let mut long = header([203, 0, 113, 7]);
    long[14] = 0x0F;
    long.resize(3000, 0);
    lab.has_connections(1);
    let started = Instant::now();
    for byte in long {
        if lab.door.connections() == 0 || slow.write_all(&[byte]).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(started.elapsed() < Duration::from_secs(20));
    lab.has_connections(0);
    assert_eq!(lab.door.counts().no_header.load(Ordering::Relaxed), 1);
}

/// The request the server sends on a connection whose roles were exchanged.
fn asked(connection: &mut SslStream<TcpStream>) -> RequestMessage {
    let mut header = [0; 8];
    connection.read_exact(&mut header).unwrap();
    let length = ttlv::message_length(&header, &ttlv::Limits::default()).unwrap();
    let mut request = header.to_vec();
    request.resize(length, 0);
    connection.read_exact(&mut request[8..]).unwrap();
    RequestMessage::decode(&ttlv::decode(&request).unwrap()).unwrap()
}

/// Answers the operation it was asked, with this payload.
fn say(connection: &mut SslStream<TcpStream>, request: &RequestMessage, payload: Vec<Ttlv>) {
    let version = request.header.version;
    let operation = request.batch_items[0].operation;
    let response = ResponseMessage {
        header: ResponseHeader::new(version, 0),
        batch_items: vec![ResponseBatchItem::success(operation, payload)],
    };
    let response = ttlv::encode(&response.encode().unwrap()).unwrap();
    connection.write_all(&response).unwrap();
}

/// Operations whose changes never end, and never come.
struct Quiet(Mutex<Vec<Sender<Changes>>>);

impl Operations for Quiet {
    fn list(&self) -> &[Operation] {
        &[]
    }

    fn perform(&self, _: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        Ok(Vec::new())
    }

    fn listen(&self, _: &str) -> Receiver<Changes> {
        let (tell, told) = channel();
        self.0.lock().unwrap().push(tell);
        told
    }
}

/// It makes no request at which its dates would be looked at.
#[test]
fn a_connection_that_listens_ends_with_its_certificate() {
    let limits = short(|limits| limits.idle_timeout = Duration::from_millis(900));
    let lab = Lab::start_with(limits, Box::new(Quiet(Mutex::default())));
    let short = lab.authority.issue_until("lab", 4);
    let mut clients = Clients::default();
    let fingerprint = Enrolment::fingerprint(&short.fingerprint());
    clients.enrol("lab", fingerprint.unwrap());
    let mut permissions = WrittenPermissions::default();
    permissions.allow("lab", vec![Operation::SetEndpointRole]);
    lab.door.replace(clients, Box::new(permissions));

    let turn = SetEndpointRoleRequest {
        endpoint_role: EndpointRole::Server.into(),
    };
    let turn = turn.encode(Version::V2_1).unwrap();
    let item = RequestBatchItem::new(Operation::SetEndpointRole, turn);
    let turn = RequestMessage::new(Version::V2_1, vec![item]);
    let turn = ttlv::encode(&turn.encode().unwrap()).unwrap();
    let mut connection = lab.connect(&short).unwrap();
    assert_eq!(reason(&exchange(&mut connection, &turn).unwrap()), None);
    let query = asked(&mut connection);
    let does = QueryResponse {
        operations: vec![Operation::Notify.into()],
        ..QueryResponse::default()
    };
    say(&mut connection, &query, does.encode(Version::V2_1).unwrap());
    // It answers all it is asked, and is let go all the same.
    let start = Instant::now();
    let mut beats = 0;
    while connection.ssl_peek(&mut [0]).is_ok_and(|read| read > 0) {
        assert!(start.elapsed() < Duration::from_secs(10), "it goes on");
        let beat = asked(&mut connection);
        say(&mut connection, &beat, Vec::new());
        beats += 1;
    }
    assert!(beats > 1, "{beats}");
}

#[test]
fn a_connection_whose_roles_were_exchanged_ends_or_goes_back() {
    let limits = Limits {
        idle_timeout: Duration::from_millis(900),
        ..Limits::default()
    };
    let lab = Lab::start_with(limits, Box::new(Quiet(Mutex::default())));
    for role in [EndpointRole::Server, EndpointRole::Client] {
        for version in Version::ALL {
            let ask = |operation, payload| {
                let item = RequestBatchItem::new(operation, payload);
                let request = RequestMessage::new(version, vec![item]);
                ttlv::encode(&request.encode().unwrap()).unwrap()
            };
            let turn = SetEndpointRoleRequest {
                endpoint_role: role.into(),
            };
            let turn = turn.encode(version).unwrap();
            let mut connection = lab.connect(&lab.lab).unwrap();
            let done = exchange(
                &mut connection,
                &ask(Operation::SetEndpointRole, turn.clone()),
            );
            let done = done.unwrap();
            assert_eq!(done.batch_items[0].payload.as_ref(), Some(&turn));

            // It does neither Notify nor Put: it has its role back.
            let query = asked(&mut connection);
            assert_eq!(query.header.version, version);
            assert_eq!(query.batch_items[0].operation, Operation::Query);
            say(&mut connection, &query, Vec::new());
            let back = asked(&mut connection);
            assert_eq!(back.batch_items[0].operation, Operation::SetEndpointRole);
            let payload = back.batch_items[0].payload.clone();
            let role = SetEndpointRoleRequest::decode(&payload, version).unwrap();
            assert_eq!(role.endpoint_role, EndpointRole::Client);
            say(&mut connection, &back, payload);
            let answer = exchange(&mut connection, &ask(Operation::Query, Vec::new()));
            assert!(answer.unwrap().batch_items[0].is_success());

            // It does Notify, and there is nothing to tell: it is asked
            // whether it is there for as long as it answers.
            exchange(&mut connection, &ask(Operation::SetEndpointRole, turn)).unwrap();
            let query = asked(&mut connection);
            let does = QueryResponse {
                operations: vec![Operation::Notify.into()],
                ..QueryResponse::default()
            };
            say(&mut connection, &query, does.encode(version).unwrap());
            for _ in 0..4 {
                let there = asked(&mut connection);
                assert_eq!(there.batch_items[0].operation, Operation::DiscoverVersions);
                say(&mut connection, &there, Vec::new());
            }
            // It stops answering, and is not waited for.
            asked(&mut connection);
            assert!(is_closed(&mut connection));
        }
    }
    // Who may not ask for it does not turn the connection.
    let mut connection = lab.connect(&lab.app).unwrap();
    let denied = exchange(&mut connection, &request(Operation::SetEndpointRole)).unwrap();
    assert_eq!(reason(&denied), Some(ResultReason::PermissionDenied));
    assert!(exchange(&mut connection, &request(Operation::Query)).is_some());

    // One that listens is asked for a password from now on: it has to come
    // back with it.
    let turn = SetEndpointRoleRequest {
        endpoint_role: EndpointRole::Server.into(),
    };
    let turn = turn.encode(Version::V2_1).unwrap();
    let item = RequestBatchItem::new(Operation::SetEndpointRole, turn);
    let turn = RequestMessage::new(Version::V2_1, vec![item]);
    let turn = ttlv::encode(&turn.encode().unwrap()).unwrap();
    let mut connection = lab.connect(&lab.lab).unwrap();
    exchange(&mut connection, &turn).unwrap();
    let query = asked(&mut connection);
    let mut clients = Clients::default();
    let fingerprint = Enrolment::fingerprint(&lab.lab.fingerprint());
    clients.enrol("lab", fingerprint.unwrap());
    let hash = PasswordHash::of("that of ana").unwrap();
    clients.add_user("lab", "ana", hash).unwrap();
    lab.door
        .replace(clients, Box::new(WrittenPermissions::default()));
    let does = QueryResponse {
        operations: vec![Operation::Notify.into()],
        ..QueryResponse::default()
    };
    say(&mut connection, &query, does.encode(Version::V2_1).unwrap());
    assert!(is_closed(&mut connection));
}

/// The profiles ask for one TLS and one port, and nothing beside them.
#[test]
fn the_door_of_the_profiles_is_one() {
    let settings = |suites: &[&str]| Settings {
        address: "127.0.0.1:5696".to_owned(),
        certificate_file: PathBuf::new(),
        key_file: PathBuf::new(),
        client_ca_file: PathBuf::new(),
        https: None,
        balancers: Vec::new(),
        minimum_tls: TlsVersion::Tls13,
        tls13_suites: suites.iter().map(|suite| (*suite).to_owned()).collect(),
        limits: Limits::default(),
    };
    let both = [SUITES[0], SUITES[1]];
    assert!(settings(&both).basic_suite());
    assert!(!settings(&SUITES).basic_suite());
    assert!(!settings(&both[..1]).basic_suite());
    assert!(!settings(&[]).basic_suite());
    let older = Settings {
        minimum_tls: TlsVersion::Tls12,
        ..settings(&both)
    };
    assert!(!older.basic_suite());
    let elsewhere = Settings {
        address: "127.0.0.1:5697".to_owned(),
        ..settings(&both)
    };
    assert!(!elsewhere.basic_suite());
    let why = settings(&["TLS_NOTHING"]).check().unwrap_err();
    assert!(why.starts_with("tls13_cipher_suites: "), "{why}");
}

/// Says by which way each request came.
struct Ways(Arc<Mutex<Vec<Way>>>);

impl Operations for Ways {
    fn list(&self) -> &[Operation] {
        &[Operation::Create]
    }

    fn perform(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.0.lock().unwrap().push(call.door);
        Ok(Vec::new())
    }
}

#[test]
fn a_client_of_the_library_is_answered_over_https_in_each_encoding() {
    let ways = Arc::new(Mutex::new(Vec::new()));
    let lab = Lab::start_with(Limits::default(), Box::new(Ways(Arc::clone(&ways))));
    let tls = TlsConfig::new()
        .ca_pem(lab.authority.pem())
        .identity_pem(lab.lab.certificate_pem(), lab.lab.key_pem());
    for version in Version::ALL {
        for encoding in ENCODINGS {
            let client = Client::builder("127.0.0.1")
                .port(lab.https)
                .tls(tls.clone());
            let client = client.https().encoding(encoding).version(version);
            let mut client = client.connect().unwrap();
            let functions = [QueryFunction::QueryOperations];
            let answer = client.query(functions).send().unwrap();
            assert!(answer.operations.contains(&Operation::Create.into()));
        }
    }
    // Which door and which encoding is known of each request, and not of the
    // connection: one may write in all of them.
    let create = request(Operation::Create);
    let mut connection = lab.connect_https(&lab.lab);
    for encoding in ENCODINGS {
        let (content_type, body) = written(encoding, &create);
        let answer = exchange_http(&mut connection, &post(content_type, &body));
        let (status, head, _) = answer.unwrap();
        assert_eq!(status, 200);
        assert!(
            head.contains(&format!("Content-Type: {content_type}")),
            "{head}"
        );
        assert!(head.contains("Cache-Control: no-cache"), "{head}");
    }
    exchange(&mut lab.connect(&lab.lab).unwrap(), &create).unwrap();
    assert_eq!(
        *ways.lock().unwrap(),
        [Way::HttpsTtlv, Way::HttpsJson, Way::HttpsXml, Way::TlsTtlv]
    );
}

/// Over HTTP one side asks and the other answers.
#[test]
fn the_roles_are_not_exchanged_over_https() {
    let lab = Lab::start_with(Limits::default(), Box::new(Quiet(Mutex::default())));
    let turn = SetEndpointRoleRequest {
        endpoint_role: EndpointRole::Server.into(),
    };
    let tls = TlsConfig::new()
        .ca_pem(lab.authority.pem())
        .identity_pem(lab.lab.certificate_pem(), lab.lab.key_pem());
    for version in Version::ALL {
        for encoding in ENCODINGS {
            let client = Client::builder("127.0.0.1").port(lab.https);
            let client = client.tls(tls.clone()).https().encoding(encoding);
            let mut client = client.version(version).connect().unwrap();
            let refused = refused_with(client.send(&turn));
            assert_eq!(refused, Some(ResultReason::OperationNotSupported));
            // The connection is what it was, and does not say it can.
            let functions = [QueryFunction::QueryOperations];
            let does = client.query(functions).send().unwrap().operations;
            assert!(!does.contains(&Operation::SetEndpointRole.into()));
        }
        let mut client = lab.client(&lab.lab, version).unwrap();
        let functions = [QueryFunction::QueryOperations];
        let does = client.query(functions).send().unwrap().operations;
        assert!(does.contains(&Operation::SetEndpointRole.into()));
    }
}

/// Who a client is, what it may, and how many connections there are: the
/// same by one door and by the other.
#[test]
fn what_one_door_refuses_does_not_pass_by_the_other() {
    let lab = Lab::start(short(|limits| limits.max_connections_per_client = 2));
    // `app` may ask for *Query* and nothing else, by either.
    for encoding in ENCODINGS {
        let mut connection = lab.connect_https(&lab.app);
        let (content_type, body) = written(encoding, &request(Operation::Interop));
        let answer = exchange_http(&mut connection, &post(content_type, &body));
        let (status, _, body) = answer.unwrap();
        assert_eq!(status, 200);
        let response = reading(encoding, &body);
        assert_eq!(reason(&response), Some(ResultReason::PermissionDenied));
    }
    lab.has_connections(0);
    // A certificate that is not enrolled, or expired, gets nothing.
    let stranger = lab.other.issue("nobody");
    for identity in [&stranger, &lab.late, &lab.stranger.issue("lab")] {
        let to = ("127.0.0.1", lab.https);
        if let Ok(mut connection) = lab.connect_to(to, identity) {
            let (content_type, body) = written(Encoding::Ttlv, &request(Operation::Query));
            assert!(exchange_http(&mut connection, &post(content_type, &body)).is_none());
        }
    }
    lab.has_connections(0);
    // The connections of a client are counted together.
    let mut first = lab.connect(&lab.lab).unwrap();
    assert!(exchange(&mut first, &request(Operation::Query)).is_some());
    let (content_type, body) = written(Encoding::Json, &request(Operation::Query));
    let query = post(content_type, &body);
    let mut second = lab.connect_https(&lab.lab);
    assert_eq!(exchange_http(&mut second, &query).unwrap().0, 200);
    assert!(!lab.answers(&lab.lab));
    // And denying its certificate closes those of both.
    let nobody = Box::new(WrittenPermissions::default());
    assert_eq!(lab.door.replace(Clients::default(), nobody), 2);
    assert!(is_closed(&mut first));
    assert!(is_closed(&mut second));
}

/// What is not a request of KMIP over HTTP has a status and nothing else: no
/// body, no name of the server, nothing for a browser.
#[test]
fn what_is_not_kmip_over_http_is_refused_and_told_nothing() {
    let lab = Lab::start(short(|limits| limits.max_request_bytes = 4096));
    let (json, body) = written(Encoding::Json, &request(Operation::Query));
    let good = post(json, &body);
    let head = String::from_utf8(good[..good.len() - body.len()].to_vec()).unwrap();
    let with = |old: &str, new: &str| {
        assert!(head.contains(old));
        [head.replace(old, new).as_bytes(), &body].concat()
    };
    let length = format!("Content-Length: {}", body.len());
    let both = format!("{length}\r\nTransfer-Encoding: chunked");
    let twice = format!("{length}\r\nContent-Length: 1");
    let long = format!("X: {}\r\nHost", "a".repeat(9000));
    let many = format!("{}Host", "X: a\r\n".repeat(200));
    let cases = [
        ("another path", with("/kmip", "/"), 404),
        ("a browser that opens it", with("POST", "GET"), 405),
        ("a browser that asks before", with("POST", "OPTIONS"), 405),
        (
            "a form",
            with(json, "application/x-www-form-urlencoded"),
            415,
        ),
        ("a text", with(json, "text/plain"), 415),
        (
            "no type",
            with("Content-Type: application/json\r\n", ""),
            415,
        ),
        ("two lengths", with(&length, &twice), 400),
        ("a length and chunks", with(&length, &both), 400),
        ("a name with a space", with("Host:", "Host :"), 400),
        ("a long line", with("Host", &long), 400),
        ("many headers", with("Host", &many), 400),
        ("no HTTP", vec![b'\n'; 64], 400),
        ("a large body", with(&length, "Content-Length: 5000"), 413),
    ];
    for (what, request, expected) in cases {
        let mut connection = lab.connect_https(&lab.lab);
        let answer = exchange_http(&mut connection, &request);
        let (status, head, body) = answer.unwrap_or_else(|| panic!("{what}: no answer"));
        assert_eq!(status, expected, "{what}");
        assert!(body.is_empty(), "{what}");
        for header in ["Server", "Access-Control", "KMIPKit", "Allow-Origin"] {
            assert!(!head.contains(header), "{what}: {head}");
        }
        if matches!(expected, 400 | 413) {
            assert!(is_closed(&mut connection), "{what}");
        }
    }
    // Each gave its place back, and the door goes on.
    let mut connection = lab.connect_https(&lab.lab);
    for _ in 0..3 {
        assert_eq!(exchange_http(&mut connection, &good).unwrap().0, 200);
    }
    lab.has_connections(1);
}

/// It is told in the encoding it was written in, and the connection goes on.
#[test]
fn a_text_that_is_no_request_is_told_so_in_its_encoding() {
    let lab = Lab::start(Limits::default());
    let mut connection = lab.connect_https(&lab.lab);
    let deep_json = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
    let cases = [
        (Encoding::Json, "{".to_owned()),
        (
            Encoding::Json,
            "{\"tag\":\"NoSuchTag\",\"value\":[]}".to_owned(),
        ),
        (Encoding::Json, deep_json),
        (Encoding::Xml, "<RequestMessage>".to_owned()),
        (
            Encoding::Xml,
            "<!DOCTYPE a [<!ENTITY b 'c'>]><a>&b;</a>".to_owned(),
        ),
        (Encoding::Xml, "<a>".repeat(5000)),
        // The error quotes what XML cannot write.
        (Encoding::Xml, "<Req\0POST\u{FFFE}>".to_owned()),
    ];
    for (encoding, text) in cases {
        let (content_type, good) = written(encoding, &request(Operation::Query));
        let answer = exchange_http(&mut connection, &post(content_type, text.as_bytes()));
        let (status, _, body) = answer.unwrap();
        assert_eq!(status, 200, "{text:.40}");
        let response = reading(encoding, &body);
        assert_eq!(
            reason(&response),
            Some(ResultReason::InvalidMessage),
            "{text:.40}"
        );
        let answer = exchange_http(&mut connection, &post(content_type, &good));
        assert_eq!(answer.unwrap().0, 200);
    }
}

/// Answers with a character that XML has no way to write.
struct Unwritable;

impl Operations for Unwritable {
    fn list(&self) -> &[Operation] {
        &[Operation::Create]
    }

    fn perform(&self, _: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let id = ttlv::Value::TextString("a\u{1}".to_owned());
        Ok(vec![Ttlv::new(Tag::UniqueIdentifier, id)])
    }
}

/// The client is told, and the connection goes on.
#[test]
fn an_answer_that_xml_cannot_write_is_told() {
    let lab = Lab::start_with(Limits::default(), Box::new(Unwritable));
    let mut connection = lab.connect_https(&lab.lab);
    let (media, create) = written(Encoding::Xml, &request(Operation::Create));
    let answer = exchange_http(&mut connection, &post(media, &create));
    let (status, _, body) = answer.unwrap();
    assert_eq!(status, 200);
    let told = reason(&reading(Encoding::Xml, &body));
    assert_eq!(told, Some(ResultReason::GeneralFailure));
    let (media, create) = written(Encoding::Json, &request(Operation::Create));
    let answer = exchange_http(&mut connection, &post(media, &create));
    assert_eq!(reason(&reading(Encoding::Json, &answer.unwrap().2)), None);
}

#[test]
fn a_client_that_falls_silent_over_https_is_cut() {
    let lab = Lab::start(short(|limits| {
        limits.idle_timeout = Duration::from_millis(300);
    }));
    let (content_type, body) = written(Encoding::Json, &request(Operation::Query));
    let whole = post(content_type, &body);
    let started = Instant::now();
    for length in [0, 10, whole.len() - body.len(), whole.len() - 1] {
        let mut connection = lab.connect_https(&lab.lab);
        connection.write_all(&whole[..length]).unwrap();
        assert!(
            !matches!(read_http(&mut connection), Some((200, ..))),
            "{length}"
        );
    }
    assert!(started.elapsed() < Duration::from_secs(10));
    lab.has_connections(0);
}
