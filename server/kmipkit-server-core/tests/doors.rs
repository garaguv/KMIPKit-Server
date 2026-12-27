//! Every operation, asked by each door and in each encoding, on a catalogue and
//! a backend: what is answered, what is done and what is written of it are the
//! same (decision 0077).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kmipkit::protocol::message::ResponseMessage;
use kmipkit::protocol::operations::ServerInformation;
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

/// What each operation was answered by this way, the objects there were at the
/// end, and the lines of the audit trail.
fn all_by(way: Way, version: Version) -> [Vec<String>; 3] {
    let lab = Lab::keeping();
    let folder = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let folder = folder.join(format!(
        "doors-{}-{version}-{}",
        std::process::id(),
        way.text()
    ));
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
    let ports = (
        door.address().unwrap().port(),
        door.https_address().unwrap().unwrap().port(),
    );
    let stop = AtomicBool::new(false);
    let answers = std::thread::scope(|scope| {
        scope.spawn(|| door.run(&stop));
        // The door ends whatever the test says.
        let answers = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ask_all(&lab, way, version, &authority, &identities, ports)
        }));
        stop.store(true, Ordering::SeqCst);
        answers
    });
    let answers = answers.unwrap_or_else(|why| std::panic::resume_unwind(why));
    let objects = lab.objects().into_iter();
    let objects = objects.map(|(_, state, has_key)| format!("{state:?} {has_key}"));
    // What the lab made for them to be asked has no door of its own.
    let mine = "SELECT DISTINCT door FROM audit WHERE client = 'reader'";
    assert_eq!(lab.texts(mine), [[Some(way.text().to_owned())]]);
    let lines = lab.audit().into_iter().map(|line| format!("{line:?}"));
    [answers, objects.collect(), lines.collect()]
}

fn ask_all(
    lab: &Lab,
    way: Way,
    version: Version,
    authority: &Authority,
    identities: &[(&str, Identity)],
    (tls, https): (u16, u16),
) -> Vec<String> {
    let port = if way == Way::TlsTtlv { tls } else { https };
    let mut connections = Vec::new();
    for (name, identity) in identities {
        let connection = http::connect(("127.0.0.1", port), authority, identity);
        connections.push((*name, connection.unwrap()));
    }
    let encoding = match way {
        Way::HttpsJson => Encoding::Json,
        Way::HttpsXml => Encoding::Xml,
        _ => Encoding::Ttlv,
    };
    let mut answers = Vec::new();
    for ask in ASKS {
        if !ask.operation.is_defined_in(version) {
            continue;
        }
        let item = (ask.item)(lab, version);
        // First who may not.
        for who in ["reader", client(ask)] {
            let mut request = RequestMessage::new(version, vec![item.clone()]);
            if who == MANAGER {
                request.header.credentials.push(of_the_manager());
            }
            let request = ttlv::encode(&request.encode().unwrap()).unwrap();
            let (_, connection) = connections
                .iter_mut()
                .find(|(name, _)| *name == who)
                .unwrap();
            let response: ResponseMessage = if way == Way::TlsTtlv {
                connection.write_all(&request).unwrap();
                let mut response = vec![0; 8];
                connection.read_exact(&mut response).unwrap();
                let header = response[..8].try_into().unwrap();
                let length = ttlv::message_length(&header, &ttlv::Limits::default()).unwrap();
                response.resize(length, 0);
                connection.read_exact(&mut response[8..]).unwrap();
                http::reading(encoding, &response)
            } else {
                let (content_type, body) = http::written(encoding, &request);
                let request = http::post(content_type, &body);
                let (status, _, body) = http::exchange_http(connection, &request).unwrap();
                assert_eq!(status, 200);
                http::reading(encoding, &body)
            };
            let answer = &response.batch_items[0];
            let payload = answer.payload.iter().flatten().map(shape);
            answers.push(format!(
                "{who}: {:?} {}: {:?} {:?} {:?} {}",
                ask.operation,
                ask.how,
                answer.result_status,
                answer.result_reason,
                answer.result_message,
                payload.collect::<Vec<_>>().join(" ")
            ));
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
        for way in [Way::HttpsTtlv, Way::HttpsJson, Way::HttpsXml] {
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
