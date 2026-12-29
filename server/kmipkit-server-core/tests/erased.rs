//! What the console answers may have a key: once it was sent, or could not be, its
//! buffer has nothing of it. The memory of this process is looked at where the
//! buffer was.
#![cfg(target_os = "linux")]

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kmipkit::protocol::operations::ServerInformation;
use kmipkit::transport::listener::HttpRequest;
use kmipkit::transport::tls::TlsVersion;
use kmipkit_server_core::door::console::{self, Answer, Body, Page, Visit};
use kmipkit_server_core::door::testing::{Authority, cheap_hash};
use kmipkit_server_core::door::{
    Clients, Door, Enrolment, Limits, NoOperations, Settings, WrittenPermissions,
};

mod http;

/// Less than what the allocator gives back to the system when it is freed.
const LENGTH: usize = 32 * 1024;

/// Where a buffer is, and what it has over and over.
#[derive(Clone, Copy)]
struct Place {
    at: usize,
    has: [u8; 16],
}

/// A body that has something nobody else has.
fn body() -> (Body, Place) {
    let mut has = [0; 16];
    openssl::rand::rand_bytes(&mut has).unwrap();
    let bytes = has.repeat(LENGTH / has.len());
    let at = bytes.as_ptr() as usize;
    (bytes.into(), Place { at, has })
}

impl Place {
    /// Whether any of it is still there. Memory that is of nobody any more has nothing.
    ///
    /// It is read into the stack: a buffer of its own could be given this very place,
    /// and write over it before it is looked at.
    fn is_there(&self) -> bool {
        let mut memory = File::open("/proc/self/mem").unwrap();
        memory.seek(SeekFrom::Start(self.at as u64)).unwrap();
        let mut bytes = [0; 1024];
        (0..LENGTH / bytes.len()).any(|_| {
            let read = memory.read_exact(&mut bytes).is_ok();
            read && bytes.chunks(self.has.len()).any(|one| one == self.has)
        })
    }

    fn goes(&self, why: &str) {
        let began = Instant::now();
        while self.is_there() {
            assert!(
                began.elapsed() < Duration::from_secs(10),
                "{why}: it is there"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// A page whose answers are remembered by where they are.
#[derive(Clone, Default)]
struct Remembers(Arc<Mutex<Vec<Place>>>);

impl Page for Remembers {
    fn answer(&self, _: &Visit<'_>, _: Result<&HttpRequest, u16>) -> Answer {
        let (body, place) = body();
        assert!(place.is_there());
        self.0.lock().unwrap().push(place);
        Answer {
            status: 200,
            headers: Vec::new(),
            body,
        }
    }
}

/// Stops the door however the test ends: what waits for it would wait for ever.
struct Stops<'a>(&'a AtomicBool);

impl Drop for Stops<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn a_body_that_is_not_sent_is_erased_when_it_is_dropped() {
    let (body, place) = body();
    assert!(place.is_there());
    assert_eq!(body[..16], place.has);
    drop(body);
    assert!(!place.is_there());
}

#[test]
fn an_answer_of_the_console_is_erased_once_it_was_sent_or_could_not_be() {
    let folder = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let folder = folder.join(format!("erased-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let authority = Authority::new("the authority");
    let (certificate_file, key_file) = authority.issue("the server").write(&folder, "server");
    std::fs::write(folder.join("ca.pem"), authority.pem()).unwrap();
    let settings = Settings {
        address: "127.0.0.1:0".to_owned(),
        certificate_file,
        key_file,
        client_ca_file: folder.join("ca.pem"),
        https: None,
        balancers: Vec::new(),
        minimum_tls: TlsVersion::Tls12,
        tls13_suites: Vec::new(),
        limits: Limits::default(),
    };
    let identity = authority.issue("operations");
    let mut clients = Clients::default();
    let enrolment = Enrolment::fingerprint(&identity.fingerprint()).unwrap();
    clients.enrol("operations", enrolment);
    let hash = cheap_hash("password");
    clients.add_user("operations", "ana", hash).unwrap();
    clients.give_console("operations", false);
    let mut door = Door::open(
        &settings,
        ("KMIPKit", ServerInformation::default()),
        clients,
        Box::new(WrittenPermissions::default()),
        Box::new(NoOperations),
    )
    .unwrap();
    let sessions = console::Settings {
        address: "127.0.0.1:0".to_owned(),
        session_idle: Duration::from_secs(900),
        session_longest: Duration::from_secs(28800),
        sessions_per_user: 4,
        max_sessions: 64,
    };
    let page = Remembers::default();
    let places = Arc::clone(&page.0);
    let address = door.open_console(&settings, &sessions, Box::new(page));
    let port = address.unwrap().port();
    std::fs::remove_dir_all(&folder).unwrap();
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let _stops = Stops(&stop);
        scope.spawn(|| door.run(&stop));
        let connect = || http::connect(("127.0.0.1", port), &authority, &identity).unwrap();
        let asks = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let place = |number: usize| {
            let began = Instant::now();
            loop {
                if let Some(place) = places.lock().unwrap().get(number) {
                    return *place;
                }
                assert!(began.elapsed() < Duration::from_secs(10), "{number}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };

        // It was sent, and is what came.
        let mut connection = connect();
        let (status, _, body) = http::exchange_http(&mut connection, asks).unwrap();
        assert_eq!((status, body.len()), (200, LENGTH));
        assert_eq!(body[..16], place(0).has);
        // Not where it was read: that is another buffer, and of this test.
        assert_ne!(body.as_ptr() as usize, place(0).at);
        place(0).goes("sent");

        // The other end is gone before it is.
        let mut connection = connect();
        connection.write_all(&asks.repeat(20)).unwrap();
        connection.get_ref().shutdown(std::net::Shutdown::Both).ok();
        drop(connection);
        place(1).goes("the connection ended");
    });
    for place in places.lock().unwrap().iter() {
        place.goes("the server stopped");
    }
}
