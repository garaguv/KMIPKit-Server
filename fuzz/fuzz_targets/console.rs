//! What a client with the console sends to its door, over a real TLS connection:
//! any bytes as all of it, as the path of a request that is right, or as the
//! body of one that signs in.
//!
//! Nobody has signed in, and nobody can: the password of the one user is made at
//! the start. So whatever it was, no call of the API is answered, each answer has
//! every header of the console and none of CORS, a path gives one of the files of
//! the page or an error, and the door goes on.
//!
//! The input is what it is (`WAYS`) and the bytes.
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
use std::sync::LazyLock;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use console::{Console, File};
use http::{connect, exchange_http};
use kmipkit::protocol::operations::ServerInformation;
use kmipkit::transport::tls::TlsVersion;
use kmipkit_server_core::door::testing::{Authority, Identity, cheap_hash};
use kmipkit_server_core::door::{
    Clients, Door, Enrolment, Limits, NoOperations, Settings, WrittenPermissions,
};
use libfuzzer_sys::fuzz_target;
use openssl::ssl::SslStream;
use product::Product;

/// What a [`Product`] lists: this one has no plugin.
pub struct BuiltIn;

const WAYS: u8 = 3;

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

struct Server {
    port: u16,
    authority: Authority,
    client: Identity,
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
        let mut password = [0; 16];
        openssl::rand::rand_bytes(&mut password).unwrap();
        clients
            .add_user("lab", "ana", cheap_hash(&format!("{password:?}")))
            .unwrap();
        clients.give_console("lab", true);
        let mut door = Door::open(
            &settings,
            ("Fuzz", ServerInformation::default()),
            clients,
            Box::new(WrittenPermissions::default()),
            Box::new(NoOperations),
        )
        .unwrap();
        let sessions = kmipkit_server_core::door::console::Settings {
            address: "127.0.0.1:0".to_owned(),
            session_idle: Duration::from_secs(900),
            session_longest: Duration::from_secs(28800),
            sessions_per_user: 4,
            max_sessions: 64,
        };
        let page = Console::new(&PRODUCT, vec!["a notice"], &FILES);
        let port = door.open_console(&settings, &sessions, Box::new(page));
        let port = port.unwrap().port();
        std::fs::remove_dir_all(&folder).unwrap();
        std::thread::spawn(move || door.run(&AtomicBool::new(false)));
        Server {
            port,
            authority,
            client,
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

static SERVER: LazyLock<Server> = LazyLock::new(Server::new);

/// Every answer in what the door said, one after another.
fn answers(mut said: &[u8]) {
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
        // Nobody signs in, so the one cookie there may be is the one that takes
        // away what the browser had.
        for cookie in head
            .lines()
            .filter_map(|line| line.strip_prefix("Set-Cookie: "))
        {
            let none = "__Host-console=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0";
            assert_eq!(cookie, none);
        }
        assert!(
            !lower.contains("\r\ncontent-type: application/json"),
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
    let headers: &[u8] = b" HTTP/1.1\r\nHost: localhost\r\nX-KMIPKit-Console: 1\r\n";
    let request = match way % WAYS {
        0 => bytes.to_vec(),
        1 => [&b"GET "[..], bytes, headers, b"\r\n"].concat(),
        _ => {
            let more = format!(
                "Origin: https://localhost\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\n\r\n",
                bytes.len()
            );
            [
                &b"POST /api/v1/session"[..],
                headers,
                more.as_bytes(),
                bytes,
            ]
            .concat()
        }
    };
    let mut connection = server.connect();
    // The door may close before it has read all of it.
    let _ = connection.write_all(&request);
    let _ = connection.shutdown();
    let _ = connection.get_ref().shutdown(std::net::Shutdown::Write);
    let mut said = Vec::new();
    let _ = connection.read_to_end(&mut said);
    answers(&said);

    let good = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let (status, _, page) = exchange_http(&mut server.connect(), good).expect("an answer");
    assert_eq!((status, &page[..]), (200, &b"the page"[..]));
});
