//! What a client sends to the door over HTTPS, over a real TLS connection:
//! any bytes as all of it, or as the body of a request whose HTTP is right,
//! in TTLV, JSON or XML.
//!
//! Whatever it was, the door goes on: a good request on another connection
//! gets its answer. A body gets one response, in its encoding, and leaves the
//! connection where the next request starts.
//!
//! The input is what it is (`WAYS`) and the bytes. There is no catalogue: what
//! an operation does is of the fuzzer `request`.
#![no_main]

#[path = "../../server/kmipkit-server-core/tests/http/mod.rs"]
mod http;

use std::io::{Read, Write};
use std::sync::atomic::AtomicBool;
use std::sync::{LazyLock, Mutex};

use http::{connect, exchange_http, post, reading, written};
use kmipkit::Version;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::protocol::operations::ServerInformation;
use kmipkit::spec::{Enumeration as _, Operation};
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::TlsVersion;
use kmipkit::ttlv::{self, Ttlv};
use kmipkit_server_core::door::testing::{Authority, Identity};
use kmipkit_server_core::door::{
    Call, Clients, Door, Enrolment, Https, Limits, Operations, Refusal, Settings,
    WrittenPermissions,
};
use libfuzzer_sys::fuzz_target;
use openssl::ssl::SslStream;

const WAYS: [Option<Encoding>; 4] = [
    None,
    Some(Encoding::Ttlv),
    Some(Encoding::Json),
    Some(Encoding::Xml),
];

/// Every operation is there, so that its payload is read, and does nothing.
struct Nothing(Vec<Operation>);

impl Operations for Nothing {
    fn list(&self) -> &[Operation] {
        &self.0
    }

    fn perform(&self, _: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        Ok(Vec::new())
    }
}

type Connection = SslStream<std::net::TcpStream>;

struct Server {
    port: u16,
    authority: Authority,
    client: Identity,
    /// A request that is right, in TTLV.
    good: Vec<u8>,
    /// The connection of the bodies.
    open: Mutex<Option<Connection>>,
}

impl Server {
    fn new() -> Server {
        let folder = std::env::temp_dir().join(format!("kmipkit-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let authority = Authority::new("the authority");
        let (certificate_file, key_file) = authority.issue("the server").write(&folder, "server");
        std::fs::write(folder.join("ca.pem"), authority.pem()).unwrap();
        let settings = Settings {
            address: "127.0.0.1:0".to_owned(),
            certificate_file,
            key_file,
            client_ca_file: folder.join("ca.pem"),
            https: Some(Https {
                address: "127.0.0.1:0".to_owned(),
                path: "/kmip".to_owned(),
                accept_other_forms: true,
            }),
            minimum_tls: TlsVersion::Tls12,
            balancers: Vec::new(),
            tls13_suites: Vec::new(),
            limits: Limits::default(),
        };
        let client = authority.issue("lab");
        let mut clients = Clients::default();
        let enrolment = Enrolment::fingerprint(&client.fingerprint()).unwrap();
        clients.enrol("lab", enrolment);
        let all: Vec<Operation> = Operation::ENTRIES.iter().map(|entry| entry.item).collect();
        let mut permissions = WrittenPermissions::default();
        permissions.allow("lab", all.clone());
        let door = Door::open(
            &settings,
            ("KMIPKit", ServerInformation::default()),
            clients,
            Box::new(permissions),
            Box::new(Nothing(all)),
        )
        .unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        let port = door.https_address().unwrap().unwrap().port();
        std::thread::spawn(move || door.run(&AtomicBool::new(false)));
        let item = RequestBatchItem::new(Operation::Query, Vec::new());
        let good = RequestMessage::new(Version::V2_1, vec![item]);
        Server {
            port,
            authority,
            client,
            good: ttlv::encode(&good.encode().unwrap()).unwrap(),
            open: Mutex::new(None),
        }
    }

    fn connect(&self) -> Connection {
        loop {
            match connect(("127.0.0.1", self.port), &self.authority, &self.client) {
                Ok(connection) => return connection,
                // By the clock of the fuzzer, which is a signal.
                Err(why) if why.contains("Interrupted system call") => {}
                Err(why) => panic!("{why}"),
            }
        }
    }

    /// A good request is answered on this connection.
    fn attends(&self, connection: &mut Connection, encoding: Encoding) {
        let (content_type, body) = written(encoding, &self.good);
        let answer = exchange_http(connection, &post(content_type, &body));
        let (status, _, body) = answer.expect("an answer to a good request");
        assert_eq!(status, 200);
        assert_eq!(reading(encoding, &body).batch_items.len(), 1);
    }
}

static SERVER: LazyLock<Server> = LazyLock::new(Server::new);

fuzz_target!(|input: &[u8]| {
    let Some((way, bytes)) = input.split_first() else {
        return;
    };
    let server = &*SERVER;
    let Some(encoding) = WAYS[usize::from(*way) % WAYS.len()] else {
        let mut connection = server.connect();
        // The door may close before it has read all of it.
        let _ = connection.write_all(bytes);
        let _ = connection.shutdown();
        let _ = connection.get_ref().shutdown(std::net::Shutdown::Write);
        let mut said = Vec::new();
        let _ = connection.read_to_end(&mut said);
        assert!(
            said.is_empty() || said.starts_with(b"HTTP/1.1 "),
            "{said:?}"
        );
        return server.attends(&mut server.connect(), Encoding::Ttlv);
    };
    let mut open = server.open.lock().unwrap();
    let connection = open.get_or_insert_with(|| server.connect());
    let (content_type, _) = written(encoding, &server.good);
    let answer = exchange_http(connection, &post(content_type, bytes));
    let (status, _, body) = answer.expect("an answer to a body");
    assert_eq!(status, 200);
    let _ = reading(encoding, &body);
    server.attends(connection, encoding);
});
