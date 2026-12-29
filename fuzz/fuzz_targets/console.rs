//! What a client with the console sends to its door, over a real TLS connection:
//! any bytes as all of it, as the path of a request that is right, or as the
//! body of one that signs in; and, with the cookie of somebody who has signed in,
//! as a path, as a whole head, as the other cookies, or as the fields of an operation of
//! KMIP.
//!
//! Nobody can sign in: the passwords are made at the start. So whatever it was, no
//! call of the API is answered without that cookie, which is in no answer; each one
//! has every header of the console and none of CORS, a path gives one of the files
//! of the page or an error, and the door goes on. An operation of KMIP is answered or is a
//! problem, and it never has what the operations of this server leave in it.
//!
//! The input is what it is (`WAYS`) and the bytes. For KMIP the first says which operation,
//! in which version.
#![no_main]
#![allow(dead_code)]

#[path = "../../server/kmipkit-server/src/console.rs"]
mod console;
#[path = "../../server/kmipkit-server-core/tests/http/mod.rs"]
mod http;
#[path = "../../server/kmipkit-server/src/product.rs"]
mod product;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use console::frame::{Answers, Call, Line, May};
use console::plain;
use console::{Console, File};
use http::{connect, exchange_http};
use kmipkit::protocol::operations::ServerInformation;
use kmipkit::spec::{Enumeration as _, Operation, Tag};
use kmipkit::transport::tls::TlsVersion;
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_server_core::door::testing::{Authority, Identity, cheap_hash};
use kmipkit_server_core::door::{
    self, Clients, Door, Enrolment, Limits, Operations, Refusal, Settings, WrittenPermissions,
};
use libfuzzer_sys::fuzz_target;
use openssl::ssl::SslStream;
use product::Product;

/// What a [`Product`] lists: this one has no plugin.
pub struct BuiltIn;

const WAYS: u8 = 7;
/// The first of those with a session.
const SIGNED_IN: u8 = 3;

static FILES: [File; 2] = [
    File {
        path: "/assets/index-B1x2Yz_9.js",
        kind: "text/javascript; charset=utf-8",
        hashed: true,
        bytes: b"the script",
    },
    File {
        path: "/index.html",
        kind: "text/html; charset=utf-8",
        hashed: false,
        bytes: b"the page",
    },
];

static PRODUCT: Product = Product {
    vendor: "Fuzz",
    name: "Fuzz",
    version: "0",
    source: None,
    notice: true,
    plugins: &[],
};

/// Every operation is there, and its answer has a key, as if the core had not looked.
struct Leaks(Vec<Operation>);

const KEY: [u8; 16] = *b"the key it leaks";

impl Operations for Leaks {
    fn list(&self) -> &[Operation] {
        &self.0
    }

    fn perform(&self, _: &mut door::Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let key = Ttlv::new(Tag::KeyMaterial, Value::ByteString(KEY.to_vec()));
        Ok(vec![Ttlv::structure(Tag::SymmetricKey, vec![key])])
    }
}

/// The calls that give back what the frame read of the path and of the query, and KMIP.
static CALLS: [Call<()>; 3] = [
    THING,
    Call {
        id: plain::ASK_KMIP,
        method: "POST",
        path: "/kmip/operations/{operation}",
        query: &["version"],
        may: May::Kmip,
        line: Line::OfKmip,
        answer: Answers::Kmip(plain::ask_kmip),
        ..THING
    },
    Call {
        id: "listThings",
        path: "/things",
        query: &["name", "refresh", "cursor", "limit"],
        answer: Answers::Json(|ask| {
            let after = ask.after()?.unwrap_or_default();
            let place = format!("{after}{}", ask.limit()?);
            ask.page(Vec::new(), Some(&place[place.len().saturating_sub(64)..]))
        }),
        ..THING
    },
];

const THING: Call<()> = Call {
    id: "getThing",
    method: "GET",
    path: "/things/{id}",
    query: &["name"],
    may: May::Look,
    line: Line::First,
    prolongs: true,
    status: 200,
    answer: Answers::Json(|ask| {
        let (id, name) = (ask.in_path("id"), ask.query("name"));
        assert!(!id.is_empty() && !id.contains('\0') && name != Some(""));
        Ok(serde_json::json!({ "id": id, "name": name }))
    }),
};

struct Server {
    port: u16,
    authority: Authority,
    client: Identity,
    /// Who signs in, by a name that no input has, or its wrong passwords would
    /// make it wait.
    user: String,
    password: String,
    /// The cookie of its session, once there is one.
    cookie: Mutex<String>,
}

/// What nobody guesses.
fn random() -> String {
    let mut bytes = [0; 16];
    openssl::rand::rand_bytes(&mut bytes).unwrap();
    bytes.map(|byte| format!("{byte:02x}")).concat()
}

impl Server {
    fn new() -> Server {
        let folder = std::env::temp_dir().join(format!("kmipkit-console-{}", std::process::id()));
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
        let client = authority.issue("lab");
        let mut clients = Clients::default();
        clients.enrol(
            "lab",
            Enrolment::fingerprint(&client.fingerprint()).unwrap(),
        );
        let (user, password) = (random(), random());
        for (name, password) in [("ana", &random()), (&*user, &password)] {
            let hash = cheap_hash(password);
            clients.add_user("lab", name, hash).unwrap();
        }
        clients.give_console("lab", true);
        clients.allow_kmip_in_the_console();
        let all: Vec<Operation> = Operation::ENTRIES.iter().map(|entry| entry.item).collect();
        let mut permissions = WrittenPermissions::default();
        permissions.allow("lab", all.clone());
        let mut door = Door::open(
            &settings,
            ("Fuzz", ServerInformation::default()),
            clients,
            Box::new(permissions),
            Box::new(Leaks(all)),
        )
        .unwrap();
        let sessions = kmipkit_server_core::door::console::Settings {
            address: "127.0.0.1:0".to_owned(),
            session_idle: Duration::from_secs(900),
            session_longest: Duration::from_secs(28800),
            sessions_per_user: 4,
            max_sessions: 64,
        };
        let page = Console::new(&PRODUCT, vec!["a notice"], &FILES, &CALLS, Arc::new(()));
        let port = door.open_console(&settings, &sessions, Box::new(page));
        let port = port.unwrap().port();
        std::fs::remove_dir_all(&folder).unwrap();
        std::thread::spawn(move || door.run(&AtomicBool::new(false)));
        Server {
            port,
            authority,
            client,
            user,
            password,
            cookie: Mutex::default(),
        }
    }

    fn connect(&self) -> SslStream<TcpStream> {
        loop {
            match connect(("127.0.0.1", self.port), &self.authority, &self.client) {
                Ok(connection) => return connection,
                // By the clock of the fuzzer, which is a signal.
                Err(why) if why.contains("Interrupted system call") => {}
                Err(why) => panic!("{why}"),
            }
        }
    }
}

impl Server {
    /// A connection, and the cookie of a session that is open. The input before may
    /// have signed it out.
    fn signed_in(&self) -> (SslStream<TcpStream>, String) {
        let mut connection = self.connect();
        let mut cookie = self.cookie.lock().unwrap_or_else(PoisonError::into_inner);
        let mut looks = |cookie: &str| {
            let looks = format!("GET /api/v1/session{HEADERS}Cookie: {cookie}\r\n\r\n");
            let said = exchange_http(&mut connection, looks.as_bytes());
            said.expect("an answer").0
        };
        if looks(&cookie) != 200 {
            let (user, password) = (&self.user, &self.password);
            let body = format!(r#"{{"user":"{user}","password":"{password}"}}"#);
            let said = exchange_http(&mut self.connect(), &signs_in(body.as_bytes()));
            let (status, head, _) = said.expect("an answer");
            assert_eq!(status, 200, "{head}");
            let (_, set) = head.split_once("Set-Cookie: ").unwrap();
            *cookie = set.split(';').next().unwrap().to_owned();
            assert_eq!(looks(&cookie), 200);
        }
        (connection, cookie.clone())
    }
}

/// The end of the first line of a request that is right, and its headers.
const HEADERS: &str = " HTTP/1.1\r\nHost: localhost\r\nX-KMIPKit-Console: 1\r\n";

fn signs_in(body: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST /api/v1/session{HEADERS}Origin: https://localhost\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

static SERVER: LazyLock<Server> = LazyLock::new(Server::new);

/// Every answer in what the door said, one after another. `signed_in`: whether
/// what was sent had a session.
fn answers(mut said: &[u8], signed_in: bool) {
    while !said.is_empty() {
        let end = said.windows(4).position(|end| end == b"\r\n\r\n");
        let Some(end) = end else {
            // Cut as the connection was.
            return;
        };
        let head = std::str::from_utf8(&said[..end]).unwrap();
        if head == "HTTP/1.1 100 Continue" {
            said = &said[end + 4..];
            continue;
        }
        let lower = head.to_lowercase();
        for header in [
            "content-security-policy: default-src 'none';",
            "x-content-type-options: nosniff",
            "x-frame-options: deny",
            "referrer-policy: no-referrer",
            "cross-origin-opener-policy: same-origin",
            "cross-origin-resource-policy: same-origin",
            "strict-transport-security: ",
            "cache-control: ",
        ] {
            assert_eq!(lower.matches(&format!("\r\n{header}")).count(), 1, "{head}");
        }
        assert!(!lower.contains("\r\naccess-control-"), "{head}");
        // No input signs in, so the one cookie there may be is the one that takes
        // away what the browser had.
        for cookie in head
            .lines()
            .filter_map(|line| line.strip_prefix("Set-Cookie: "))
        {
            let none = "__Host-console=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0";
            assert_eq!(cookie, none);
        }
        assert!(
            signed_in || !lower.contains("\r\ncontent-type: application/json"),
            "{head}"
        );
        let length = lower.split("\r\ncontent-length: ").nth(1).unwrap_or("0");
        let length: usize = length.lines().next().unwrap().parse().unwrap();
        let rest = &said[end + 4..];
        // The answer to a HEAD has its length and no body.
        let follows = rest
            .get(length..)
            .filter(|_| !rest.starts_with(b"HTTP/1.1 "));
        said = follows.unwrap_or(if rest.starts_with(b"HTTP/1.1 ") {
            rest
        } else {
            &[]
        });
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((way, bytes)) = input.split_first() else {
        return;
    };
    let server = &*SERVER;
    let way = way % WAYS;
    let signed_in = way >= SIGNED_IN;
    let (mut connection, cookie) = match signed_in {
        true => server.signed_in(),
        false => (server.connect(), String::new()),
    };
    let (headers, own) = (HEADERS.as_bytes(), cookie.as_bytes());
    let request = match way {
        0 => bytes.to_vec(),
        1 => [&b"GET "[..], bytes, headers, b"\r\n"].concat(),
        2 => signs_in(bytes),
        3 => [&b"GET "[..], bytes, headers, b"Cookie: ", own, b"\r\n\r\n"].concat(),
        4 => [bytes, b"\r\nCookie: ", own, b"\r\n\r\n"].concat(),
        5 => {
            let looks = [&b"GET /api/v1/session"[..], headers, b"Cookie: "].concat();
            [&looks[..], bytes, b"; ", own, b"\r\n\r\n"].concat()
        }
        _ => {
            let (which, bytes) = bytes.split_first().unwrap_or((&0, bytes));
            let all = Operation::ENTRIES;
            let (which, version) = (usize::from(*which), ["3.0", "2.1", "2.0"]);
            let operation = all[which % all.len()].wire_name;
            let version = version[which / all.len() % version.len()];
            let head = format!(
                "POST /api/v1/kmip/operations/{operation}?version={version}{HEADERS}Origin: https://localhost\r\n\
                 Content-Type: application/json\r\nCookie: {cookie}\r\nContent-Length: {}\r\n\r\n",
                bytes.len()
            );
            [head.as_bytes(), bytes].concat()
        }
    };
    // The door may close before it has read all of it.
    let _ = connection.write_all(&request);
    let _ = connection.shutdown();
    let _ = connection.get_ref().shutdown(std::net::Shutdown::Write);
    let mut said = Vec::new();
    let _ = connection.read_to_end(&mut said);
    answers(&said, signed_in);
    let token = own
        .split(|byte| *byte == b'=')
        .next_back()
        .unwrap_or_default();
    let is_told = |token: &[u8]| said.windows(token.len()).any(|part| part == token);
    assert!(token.is_empty() || !is_told(token), "the token is told");
    let key = KEY.map(|byte| format!("{byte:02X}")).concat();
    assert!(!is_told(key.as_bytes()), "a key is told");

    let good = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let (status, _, page) = exchange_http(&mut server.connect(), good).expect("an answer");
    assert_eq!((status, &page[..]), (200, &b"the page"[..]));
});
