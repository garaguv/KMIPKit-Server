//! Every operation, asked by each door and in each encoding, on a catalogue and
//! a backend: what is answered, what is done and what is written of it are the
//! same (decision 0077).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::ResponseMessage;
use kmipkit::protocol::operations::{
    LoginRequest, LoginResponse, LogoutRequest, ServerInformation,
};
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::TlsVersion;
use kmipkit::ttlv::Value;
use kmipkit_server_core::door::testing::{Authority, Identity};
use kmipkit_server_core::door::{Door, Enrolment, Https, Limits, Settings, Way};

mod http;
mod lab;
use lab::asks::{ASKS, client};
use lab::*;

/// The clients that ask here. `reader` may not do any of it.
const CLIENTS: [&str; 3] = ["lab", MANAGER, "reader"];

const WAYS: [Way; 4] = [Way::TlsTtlv, Way::HttpsTtlv, Way::HttpsJson, Way::HttpsXml];

/// The tags, the types and the values that are not new in each run.
fn shape(item: &ttlv::Ttlv) -> String {
    let value = match &item.value {
        Value::Structure(items) => items.iter().map(shape).collect::<Vec<_>>().join(" "),
        value @ (Value::Enumeration(_) | Value::Boolean(_) | Value::Integer(_)) => {
            format!("{value:?}")
        }
        value => format!("{:?}", value.item_type()),
    };
    format!("{}({value})", item.tag)
}

/// A door that is open while `then` runs, on both addresses.
struct Open {
    authority: Authority,
    identities: [(&'static str, Identity); 3],
    tls: u16,
    https: u16,
}

type Connection = openssl::ssl::SslStream<std::net::TcpStream>;

impl Open {
    fn during<T>(lab: &Lab, name: &str, then: impl FnOnce(&Open) -> T) -> T {
        let folder = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let folder = folder.join(format!("doors-{}-{name}", std::process::id()));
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
                accept_other_forms: false,
            }),
            minimum_tls: TlsVersion::Tls12,
            balancers: Vec::new(),
            tls13_suites: Vec::new(),
            limits: Limits::default(),
        };
        let (mut clients, permissions) = who();
        let identities = CLIENTS.map(|name| (name, authority.issue(name)));
        for (name, identity) in &identities {
            clients.enrol(
                *name,
                Enrolment::fingerprint(&identity.fingerprint()).unwrap(),
            );
        }
        let door = Door::open(
            &settings,
            ("KMIPKit", ServerInformation::default()),
            clients,
            Box::new(permissions),
            Box::new(Arc::clone(&lab.core)),
        );
        let door = door.unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        let open = Open {
            authority,
            identities,
            tls: door.address().unwrap().port(),
            https: door.https_address().unwrap().unwrap().port(),
        };
        let stop = AtomicBool::new(false);
        let done = std::thread::scope(|scope| {
            scope.spawn(|| door.run(&stop));
            // The door ends whatever the test says.
            let then = std::panic::AssertUnwindSafe(|| then(&open));
            let done = std::panic::catch_unwind(then);
            stop.store(true, Ordering::SeqCst);
            done
        });
        done.unwrap_or_else(|why| std::panic::resume_unwind(why))
    }

    fn connect(&self, way: Way, who: &str) -> Connection {
        let port = if way == Way::TlsTtlv {
            self.tls
        } else {
            self.https
        };
        let mut identities = self.identities.iter();
        let (_, identity) = identities.find(|(name, _)| *name == who).unwrap();
        http::connect(("127.0.0.1", port), &self.authority, identity).unwrap()
    }
}

/// What a request is answered by this way.
fn asked(way: Way, connection: &mut Connection, request: &RequestMessage) -> ResponseMessage {
    let request = ttlv::encode(&request.encode().unwrap()).unwrap();
    let encoding = match way {
        Way::HttpsJson => Encoding::Json,
        Way::HttpsXml => Encoding::Xml,
        _ => Encoding::Ttlv,
    };
    if way == Way::TlsTtlv {
        connection.write_all(&request).unwrap();
        let mut response = vec![0; 8];
        connection.read_exact(&mut response).unwrap();
        let header = response[..8].try_into().unwrap();
        let length = ttlv::message_length(&header, &ttlv::Limits::default()).unwrap();
        response.resize(length, 0);
        connection.read_exact(&mut response[8..]).unwrap();
        return http::reading(encoding, &response);
    }
    let (content_type, body) = http::written(encoding, &request);
    let request = http::post(content_type, &body);
    let (status, _, body) = http::exchange_http(connection, &request).unwrap();
    assert_eq!(status, 200);
    http::reading(encoding, &body)
}

/// What each operation was answered by this way, the objects there were at the
/// end, and the lines of the audit trail.
fn all_by(way: Way, version: Version) -> [Vec<String>; 3] {
    let lab = Lab::keeping();
    let name = format!("{version}-{}", way.text());
    let answers = Open::during(&lab, &name, |open| ask_all(&lab, open, way, version));
    let objects = lab.objects().into_iter();
    let objects = objects.map(|(_, state, has_key)| format!("{state:?} {has_key}"));
    // What the lab made for them to be asked has no door of its own.
    let mine = "SELECT DISTINCT door FROM audit WHERE client = 'reader'";
    assert_eq!(lab.texts(mine), [[Some(way.text().to_owned())]]);
    // The name of a key that wraps is another in each lab.
    let lines = lab.audit().into_iter().map(|mut line| {
        let unnamed = line.3.split_once(" with ").map(|(said, _)| said.to_owned());
        line.3 = unnamed.unwrap_or(line.3);
        format!("{line:?}")
    });
    [answers, objects.collect(), lines.collect()]
}

fn ask_all(lab: &Lab, open: &Open, way: Way, version: Version) -> Vec<String> {
    let mut connections = CLIENTS.map(|name| (name, open.connect(way, name)));
    let mut answers = Vec::new();
    let mut ask = |who: &str, operation: Operation, how: &str, item: RequestBatchItem| {
        let mut request = RequestMessage::new(version, vec![item]);
        if who == MANAGER {
            request.header.credentials.push(of_the_manager());
        }
        let mut connections = connections.iter_mut();
        let (_, connection) = connections.find(|(name, _)| *name == who).unwrap();
        let response = asked(way, connection, &request);
        let answer = &response.batch_items[0];
        let payload = answer.payload.iter().flatten().map(shape);
        answers.push(format!(
            "{who}: {operation:?} {how}: {:?} {:?} {:?} {}",
            answer.result_status,
            answer.result_reason,
            answer.result_message,
            payload.collect::<Vec<_>>().join(" ")
        ));
    };
    for one in ASKS {
        if one.operation.is_defined_in(version) {
            let item = (one.item)(lab, version);
            // First who may not.
            ask("reader", one.operation, one.how, item.clone());
            ask(client(one), one.operation, one.how, item);
        }
    }
    // The rest, what the door answers itself and what is refused, with nothing
    // in them. The roles are exchanged by one door alone.
    for operation in Operation::ENTRIES.iter().map(|entry| entry.item) {
        let in_asks = ASKS.iter().any(|one| one.operation == operation);
        let here = operation.is_defined_in(version) && operation != Operation::SetEndpointRole;
        if here && !in_asks {
            let item = RequestBatchItem::new(operation, Vec::new());
            ask("lab", operation, "", item);
        }
    }
    answers
}

#[test]
fn every_operation_is_the_same_by_each_door_and_in_each_encoding() {
    for version in Version::ALL {
        let first = all_by(Way::TlsTtlv, version);
        let (denied, done): (Vec<_>, Vec<_>) = first[0]
            .iter()
            .partition(|answer| answer.starts_with("reader"));
        assert!(
            denied
                .iter()
                .all(|answer| answer.contains("PermissionDenied"))
        );
        let done = done.iter().filter(|answer| answer.contains("Success"));
        assert!(done.count() > 20, "{:#?}", first[0]);
        for way in &WAYS[1..] {
            let way = *way;
            let other = all_by(way, version);
            for (one, another) in first.iter().zip(&other) {
                for (one, another) in one.iter().zip(another) {
                    assert_eq!(one, another, "{version} {}", way.text());
                }
                assert_eq!(one.len(), another.len(), "{version} {}", way.text());
            }
        }
    }
}

/// A ticket is of the server and of the certificate it was given on, and not
/// of the door: what one gives, the other takes, and ends.
#[test]
fn a_ticket_that_one_door_gives_is_taken_and_ended_by_the_other() {
    for version in Version::ALL {
        let login = || {
            let login = LoginRequest::default().encode(version);
            RequestBatchItem::new(Operation::Login, login.unwrap())
        };
        let lab = Lab::new();
        Open::during(&lab, &format!("tickets-{version}"), |open| {
            let mut connections = WAYS.map(|way| (way, open.connect(way, MANAGER)));
            let mut ask = |way: Way, credential: &Credential, item| {
                let mut connections = connections.iter_mut();
                let (_, connection) = connections.find(|(by, _)| *by == way).unwrap();
                let mut request = RequestMessage::new(version, vec![item]);
                request.header.credentials.push(credential.clone());
                let mut response = asked(way, connection, &request);
                let answer = response.batch_items.remove(0);
                match answer.result_reason {
                    None => Ok(answer.payload.unwrap_or_default()),
                    Some(reason) => Err(reason.known().unwrap()),
                }
            };
            for gives in WAYS {
                for takes in WAYS {
                    let pair = (version, gives, takes);
                    let given = ask(gives, &of_the_manager(), login());
                    let ticket = LoginResponse::decode(&given.unwrap(), version);
                    let ticket = ticket.unwrap().ticket;
                    let with = Credential::Ticket(ticket.clone());
                    ask(takes, &with, create_item(version)).expect("a ticket of the other door");
                    // As by the same door, it gives no other.
                    let another = ask(takes, &with, login());
                    assert_eq!(another, Err(ResultReason::PermissionDenied), "{pair:?}");
                    let logout = LogoutRequest { ticket };
                    let logout = logout.encode(version).unwrap();
                    let logout = RequestBatchItem::new(Operation::Logout, logout);
                    ask(takes, &with, logout).expect("the logout");
                    for way in [gives, takes] {
                        let after = ask(way, &with, create_item(version));
                        assert_eq!(after, Err(ResultReason::InvalidTicket), "{pair:?}");
                    }
                }
            }
            // On another certificate it is nothing, by any door.
            let given = ask(Way::TlsTtlv, &of_the_manager(), login());
            let ticket = LoginResponse::decode(&given.unwrap(), version);
            let with = Credential::Ticket(ticket.unwrap().ticket);
            let mut request = RequestMessage::new(version, vec![create_item(version)]);
            request.header.credentials.push(with);
            for way in WAYS {
                let response = asked(way, &mut open.connect(way, "lab"), &request);
                let reason = response.batch_items[0].result_reason;
                assert_eq!(
                    reason.unwrap().known(),
                    Some(ResultReason::InvalidTicket),
                    "{way:?}"
                );
            }
        });
    }
}
