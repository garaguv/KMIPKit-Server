//! Who may come in and who is in, as a server that runs says it; and that nothing of
//! what lets somebody in is ever in an answer.

use std::collections::BTreeSet;
use std::net::TcpStream;
use std::time::Instant;

use kmipkit::Version;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::objects::{Certificate, ManagedObject, PasswordCredential};
use kmipkit::protocol::operations::{
    CreateCredentialRequest, CreateGroupRequest, CreateUserRequest, DestroyRequest, LoginRequest,
    LoginResponse, Payload,
};
use kmipkit::spec::{CertificateType, CredentialType, ResultStatus, Tag};
use kmipkit::ttlv::{self, Ttlv};
use kmipkit_plugin::Client;
use kmipkit_server_core::core::tenants::add_tenant;
use kmipkit_server_core::door::testing::{Authority, Desk, cheap_hash};
use kmipkit_server_core::door::{Clients, MAKE_USERS, PasswordHash, Wrapping, WrittenPermissions};
use kmipkit_server_core::store::KeptTicket;
use openssl::base64::encode_block;
use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode};
use openssl::x509::X509;
use serde_json::Value;

use super::super::testing::Lab;
use super::super::*;
use super::*;
use crate::console::tests::{CHANGES, LOOKS, WRITTEN};

const V: Version = Version::V3_0;
const HOUR: Duration = Duration::from_secs(3600);
/// The password of the user `eve` of the file, and that of those KMIP makes.
const OF_EVE: &str = "a password that eve alone has";
const MADE: &str = "a password that KMIP was told";
/// The name of a client, as a file may write it, and as a path has it.
const ODD: &str = "a/b'; DROP TABLE \"tickets\";--\n\u{1F511}";
const ODD_IN_A_PATH: &str = "a%2Fb%27%3B%20DROP%20TABLE%20%22tickets%22%3B--%0A%F0%9F%94%91";

/// A server whose file has these clients, besides `admin`, who asks:
///
/// - `house`, with the user `eve`, who may make others;
/// - [`ODD`], enrolled by a serial number, and `by subject`, both with no user.
struct House {
    lab: Lab,
    /// The door of KMIP with no connection, on the same core.
    desk: Desk,
    eve: PasswordHash,
    authority: Authority,
    of_odd: X509,
}

impl House {
    fn new() -> House {
        let lab = Lab::new();
        let authority = Authority::new("an authority");
        let of_odd = authority.issue("odd").certificate_pem();
        let of_odd = X509::from_pem(&of_odd).unwrap();
        let nobody = Desk::new(
            Box::new(WrittenPermissions::default()),
            Box::new(Arc::clone(&lab.server.core)),
        );
        let mut house = House {
            lab,
            desk: nobody,
            eve: cheap_hash(OF_EVE),
            authority,
            of_odd,
        };
        house.reads_again(|_| {});
        house
    }

    /// The file is read again, with this besides.
    fn reads_again(&mut self, besides: impl Fn(&mut Clients)) {
        let [(clients, permissions), (of_desk, also)] = [(); 2].map(|()| self.written(&besides));
        self.lab.console.door.replace(clients, permissions);
        let core = Box::new(Arc::clone(&self.lab.server.core));
        self.desk = Desk::with_users(of_desk, also, core);
    }

    fn written(&self, besides: impl Fn(&mut Clients)) -> (Clients, Box<WrittenPermissions>) {
        let (mut clients, mut permissions) = (Clients::default(), WrittenPermissions::default());
        // Each time the same hash: another would end the sessions of `ana`.
        static ANA: std::sync::OnceLock<PasswordHash> = std::sync::OnceLock::new();
        let ana = ANA.get_or_init(|| cheap_hash(WRITTEN.password)).clone();
        let admin = Enrolment::fingerprint(&self.lab.console.admin.fingerprint());
        clients.enrol("admin", admin.unwrap());
        clients.add_user("admin", "ana", ana).unwrap();
        clients.give_console("admin", true);

        clients.enrol("house", Enrolment::Fingerprint([0xAB; 32]));
        clients.add_user("house", "eve", self.eve.clone()).unwrap();
        clients.give_console("house", false);
        let readers = vec![Operation::Get, Operation::Locate];
        let writers = vec![Operation::Locate, Operation::Encrypt, Operation::Login];
        let groups = vec![("readers".into(), readers), ("writers".into(), writers)];
        clients.allow_made_users("house", groups);
        // Not in the order of KMIP, and without one of what a group has.
        let mut may = vec![Operation::Login, Operation::Locate, Operation::Get];
        may.extend(MAKE_USERS);
        may.push(Operation::Destroy);
        permissions.allow("house", may);
        permissions.allow_processing_with("house", vec![State::Compromised, State::Deactivated]);
        permissions.allow_with_wrapped_keys("house", vec![Wrapping::Trust, Wrapping::AsKept]);

        let (pem, like) = (self.authority.pem(), self.of_odd.to_pem().unwrap());
        let by_serial = Enrolment::issuer_and_serial_number(&pem, &self.serial(), &pem);
        clients.enrol(ODD, by_serial.unwrap());
        let by_subject = Enrolment::issuer_and_subject_of(&like, &pem);
        clients.enrol("by subject", by_subject.unwrap());
        besides(&mut clients);
        (clients, Box::new(permissions))
    }

    fn serial(&self) -> String {
        let serial = self.of_odd.serial_number().to_bn().unwrap();
        serial.to_hex_str().unwrap().to_string()
    }

    /// What KMIP answers a user of `house`, on a connection with this certificate.
    fn asks(&self, user: (&str, &str), operation: Operation, request: &impl Payload) -> Vec<Ttlv> {
        let item = RequestBatchItem::new(operation, request.encode(V).unwrap());
        let mut message = RequestMessage::new(V, vec![item]);
        message.header.credentials = vec![Credential::UsernameAndPassword {
            username: user.0.to_owned(),
            password: Some(user.1.to_owned().into()),
        }];
        let whose = Client::new("house", [0xAB; 32], "CN=house", "CN=an authority");
        let bytes = ttlv::encode(&message.encode().unwrap()).unwrap();
        let answer = ttlv::decode(&self.desk.answer(&whose, &bytes)).unwrap();
        let mut items = ResponseMessage::decode(&answer).unwrap().batch_items;
        let item = items.remove(0);
        assert_eq!(item.result_status, ResultStatus::Success, "{item:?}");
        item.payload.unwrap_or_default()
    }

    /// Makes something as `eve`, and gives its identifier.
    fn makes(&self, operation: Operation, request: &impl Payload) -> String {
        let fields = self.asks(("eve", OF_EVE), operation, request);
        let id = fields.iter().find(|one| one.tag == Tag::UniqueIdentifier);
        match Identifier::decode(id.unwrap(), V) {
            Ok(Identifier::Id(id)) => id,
            other => panic!("{other:?}"),
        }
    }

    fn password(&self) -> String {
        let credential = PasswordCredential {
            password: Some(MADE.to_owned().into()),
            password_salt: None,
            password_salt_algorithm: None,
            salted_password: None,
            iteration_count: None,
        };
        let request = CreateCredentialRequest {
            credential_type: CredentialType::Password.into(),
            attributes: Vec::new(),
            credential: ManagedObject::PasswordCredential(credential),
        };
        self.makes(Operation::CreateCredential, &request)
    }

    fn certificate(&self, pem: &[u8]) -> String {
        let der = X509::from_pem(pem).unwrap().to_der().unwrap();
        let certificate = Certificate::new(CertificateType::X509, der);
        let request = CreateCredentialRequest {
            credential_type: CredentialType::Certificate.into(),
            attributes: Vec::new(),
            credential: ManagedObject::Certificate(certificate),
        };
        self.makes(Operation::CreateCredential, &request)
    }

    fn group(&self, name: &str) -> String {
        let attributes = vec![Attribute::Name(Name::new(name))];
        self.makes(Operation::CreateGroup, &CreateGroupRequest { attributes })
    }

    fn user(&self, name: &str, credentials: &[&str], groups: &[&str]) -> String {
        let to = |id: &&str| Identifier::Reference((*id).to_owned());
        let mut attributes = vec![Attribute::Name(Name::new(name))];
        attributes.extend(credentials.iter().map(to).map(Attribute::CredentialLink));
        attributes.extend(groups.iter().map(to).map(Attribute::GroupLink));
        self.makes(Operation::CreateUser, &CreateUserRequest { attributes })
    }

    /// A user whose credential is a certificate of its own, which costs less.
    fn robot(&self, name: &str) -> String {
        let pem = self.authority.issue(name).certificate_pem();
        self.user(name, &[&self.certificate(&pem)], &[])
    }

    fn destroys(&self, id: &str) {
        let unique_identifier = Some(Identifier::Id(id.to_owned()));
        let request = DestroyRequest { unique_identifier };
        self.asks(("eve", OF_EVE), Operation::Destroy, &request);
    }

    /// The value of a new ticket.
    fn logs_in(&self, user: (&str, &str), request: &LoginRequest) -> Vec<u8> {
        let fields = self.asks(user, Operation::Login, request);
        let ticket = LoginResponse::decode(&fields, V).unwrap().ticket;
        ticket.ticket_value.to_vec()
    }

    /// The ticket `number` of `eve` of `house`, put in the catalogue.
    fn keeps(&self, number: u8, lasts: Duration, change: impl FnOnce(&mut KeptTicket)) {
        let mut ticket = KeptTicket {
            value: [number; 32],
            client: "house".to_owned(),
            certificate: [number; 32],
            user: Some("eve".to_owned()),
            verifier: Some(sha256(self.eve.text().as_bytes())),
            uses_left: None,
        };
        change(&mut ticket);
        let mut tx = self.lab.server.store.begin().unwrap();
        let kept = tx.keep_ticket("default", &ticket, lasts, 9 * HOUR, 1000);
        assert!(kept.unwrap());
        tx.commit().unwrap();
    }

    /// The certificates of the tickets of `house` in a page, as `number`s, and the
    /// next one.
    fn tickets(&self, query: &str) -> (Vec<u8>, Option<String>) {
        let page = self.lab.looks(&format!("/clients/house/tickets{query}"));
        let numbers = items(&page).iter().map(|ticket| {
            let certificate = ticket["certificate_sha256"].as_str().unwrap();
            u8::from_str_radix(&certificate[..2], 16).unwrap()
        });
        (numbers.collect(), next(&page))
    }
}

fn items(page: &Value) -> &Vec<Value> {
    page["items"].as_array().unwrap()
}

fn next(page: &Value) -> Option<String> {
    page["next"].as_str().map(str::to_owned)
}

fn of<'a>(page: &'a Value, field: &str) -> Vec<&'a str> {
    let all = items(page).iter();
    all.map(|one| one[field].as_str().unwrap()).collect()
}

/// A connection to the door of KMIP, which says nothing.
fn connects(
    lab: &Lab,
    identity: &kmipkit_server_core::door::testing::Identity,
) -> SslStream<TcpStream> {
    let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    let certificate = X509::from_pem(&identity.certificate_pem()).unwrap();
    tls.set_certificate(&certificate).unwrap();
    let key = PKey::private_key_from_pem(&identity.key_pem()).unwrap();
    tls.set_private_key(&key).unwrap();
    let tcp = TcpStream::connect(lab.console.door.address().unwrap()).unwrap();
    tls.build().connect("localhost", tcp).unwrap()
}

#[test]
fn the_clients_are_those_of_the_file_in_its_order() {
    let mut house = House::new();
    let clients = house.lab.looks("/clients");
    assert_eq!(of(&clients, "name"), ["admin", "house", ODD, "by subject"]);
    let ca = X509::from_pem(&house.authority.pem()).unwrap();
    let authority = hex(&sha256(
        &ca.public_key().unwrap().public_key_to_der().unwrap(),
    ));
    let admin = house.lab.console.admin.fingerprint().to_lowercase();
    let [of_admin, of_house, odd, by_subject] = &items(&clients)[..] else {
        panic!("{clients}");
    };
    assert_eq!(
        of_admin["certificate"],
        json!({ "by": "certificate_sha256", "sha256": admin })
    );
    // Who asks is in.
    assert_eq!(
        (&of_admin["console"], &of_admin["connections"]),
        (&json!("change"), &json!(1))
    );
    assert_eq!(
        *of_house,
        json!({
            "name": "house",
            "tenant": "default",
            "certificate": { "by": "certificate_sha256", "sha256": "ab".repeat(32) },
            "console": "look",
            "operations": [
                "Login", "Locate", "Get", "CreateCredential", "CreateGroup", "CreateUser", "Destroy"
            ],
            "process_with_keys": ["Deactivated", "Compromised"],
            "wrapped_keys": ["as_kept", "trust"],
            "users": [{ "name": "eve" }],
            "kmip_users": { "groups": [
                { "name": "readers", "operations": ["Get", "Locate"] },
                { "name": "writers", "operations": ["Locate", "Encrypt", "Login"] },
            ] },
            "connections": 0,
        })
    );
    assert_eq!(
        *odd,
        json!({
            "name": ODD,
            "tenant": "default",
            "certificate": {
                "by": "issuer_and_serial_number",
                "serial_number": house.serial().to_lowercase(),
                "issuer_key_sha256": authority,
            },
            "console": null,
            "operations": [],
            "process_with_keys": [],
            "wrapped_keys": [],
            "users": [],
            "kmip_users": null,
            "connections": 0,
        })
    );
    let subject = house.of_odd.subject_name().to_der().unwrap();
    assert_eq!(
        by_subject["certificate"],
        json!({
            "by": "issuer_and_subject_of",
            "subject": "CN=odd",
            "subject_sha256": hex(&sha256(&subject)),
            "issuer_key_sha256": authority,
        })
    );

    // One alone is the same, with its connections, and nothing else.
    let mut alone = of_house.clone();
    alone["open"] = json!([]);
    assert_eq!(house.lab.looks("/clients/house"), alone);

    // One that was read again says it at once.
    house.reads_again(|clients| clients.enrol("new", Enrolment::Fingerprint([0xCD; 32])));
    let clients = house.lab.looks("/clients");
    assert_eq!(items(&clients).len(), 5);
    assert_eq!(items(&clients)[4]["name"], "new");
}

#[test]
fn the_certificates_that_are_denied_are_those_of_the_file() {
    let mut house = House::new();
    let denied = house.lab.looks("/denied-certificates");
    assert_eq!(denied, json!({ "items": [], "may_be_rewritten": false }));
    let (pem, serial) = (house.authority.pem(), "4C019A77D0");
    let by_serial = |clients: &mut Clients| {
        clients.deny(Enrolment::issuer_and_serial_number(&pem, serial, &pem).unwrap());
    };
    house.reads_again(by_serial);
    let denied = house.lab.looks("/denied-certificates");
    assert_eq!(items(&denied)[0]["serial_number"], "4c019a77d0");
    assert_eq!(denied["may_be_rewritten"], false);
    // By its fingerprint, and a client is enrolled by its subject.
    house.reads_again(|clients| {
        by_serial(clients);
        clients.deny(Enrolment::Fingerprint([0xEF; 32]));
    });
    let denied = house.lab.looks("/denied-certificates");
    let by: Vec<_> = of(&denied, "by");
    assert_eq!(by, ["issuer_and_serial_number", "certificate_sha256"]);
    assert_eq!(items(&denied)[1]["sha256"], "ef".repeat(32));
    assert_eq!(denied["may_be_rewritten"], true);
}

#[test]
fn a_client_has_its_connections_and_not_those_of_another() {
    let house = House::new();
    let lab = &house.lab;
    assert_eq!(lab.looks("/clients/house")["open"], json!([]));
    // The certificate of `looks` is of nobody in this file: it is that of a user
    // KMIP makes, by the door of KMIP.
    let of_looks = house.certificate(&lab.console.looks.certificate_pem());
    house.user("robot", &[&of_looks], &[]);
    let connections = [(); 2].map(|()| connects(lab, &lab.console.looks));
    let addresses = connections.each_ref().map(|one| {
        let address = one.get_ref().local_addr().unwrap();
        json!({
            "address": address.to_string(),
            "certificate_sha256": lab.console.looks.fingerprint().to_lowercase(),
            "kmip_user": true,
        })
    });
    // The client has ended its handshake before the server counts it.
    let began = Instant::now();
    let until = |expected: usize| loop {
        let client = lab.looks("/clients/house");
        if client["connections"] == expected {
            break client;
        }
        assert!(began.elapsed() < Duration::from_secs(20), "{client}");
        std::thread::sleep(Duration::from_millis(20));
    };
    let client = until(2);
    let open = client["open"].as_array().unwrap();
    assert_eq!(open.len(), 2);
    assert!(addresses.iter().all(|one| open.contains(one)), "{client}");
    let clients = lab.looks("/clients");
    assert_eq!(items(&clients)[1]["connections"], 2);
    // That of the console, of a user of the file.
    let admin = lab.looks("/clients/admin");
    assert_eq!(
        admin["connections"],
        admin["open"].as_array().unwrap().len()
    );
    assert_eq!(admin["open"][0]["kmip_user"], false);
    let [one, _still_open] = connections;
    drop(one);
    until(1);
}

#[test]
fn a_name_that_is_not_of_a_client_is_not_found_whatever_it_is() {
    let house = House::new();
    let lab = &house.lab;
    let rest = ["", "/kmip-users", "/tickets"];
    for path in rest {
        // It has a slash, a quote, a new line and what is not ASCII.
        let said = lab.asks("GET", &format!("/clients/{ODD_IN_A_PATH}{path}"));
        assert_eq!(said.status, 200, "{path}");
        let long = "x".repeat(300);
        for name in [
            "nobody",
            "HOUSE",
            "house%20",
            "..%2F..%2Fetc%2Fpasswd",
            "%27%20OR%20%271%27%3D%271",
            "%28users%29%20house",
            &long,
        ] {
            let said = lab.asks("GET", &format!("/clients/{name}{path}"));
            assert_eq!((said.status, &*said.code()), (404, "not_found"), "{name}");
            // It is not said back.
            assert_eq!(said.json()["detail"], "there is no such client");
        }
        for name in ["%00", "house%00", "%ff", "%2", &"x".repeat(1025)] {
            let said = lab.asks("GET", &format!("/clients/{name}{path}"));
            assert_eq!((said.status, &*said.code()), (400, "bad_request"), "{name}");
        }
    }
    assert_eq!(lab.looks(&format!("/clients/{ODD_IN_A_PATH}"))["name"], ODD);
}

#[test]
fn the_users_kmip_made_come_with_their_groups_and_no_credential() {
    let house = House::new();
    let path = "/clients/house/kmip-users";
    let none = json!({ "items": [], "next": null });
    assert_eq!(house.lab.looks(path), none);
    let [readers, writers, others] = ["readers", "writers", "others"].map(|name| house.group(name));
    let marta = house.user(
        "marta",
        &[&house.password()],
        &[&readers, &writers, &others],
    );
    let gone = house.group("gone");
    let certificate = house.certificate(&house.authority.issue("luis").certificate_pem());
    let luis = house.user("luis", &[&certificate, &house.password()], &[&others]);
    house.destroys(&gone);
    let page = house.lab.looks(path);
    let made_at = [0, 1].map(|one| items(&page)[one]["made_at"].clone());
    assert_eq!(
        page,
        json!({
            "items": [
                {
                    "id": luis, "name": "luis", "groups": ["others"], "operations": [],
                    "has_password": true, "has_certificate": true, "made_at": made_at[0],
                },
                {
                    "id": marta, "name": "marta", "groups": ["readers", "writers", "others"],
                    // Each once, and not what the client may not.
                    "operations": ["Get", "Locate", "Login"],
                    "has_password": true, "has_certificate": false, "made_at": made_at[1],
                },
            ],
            "next": null,
        })
    );
    let today = &rfc3339(SystemTime::now())[..7];
    assert!(made_at[0].as_str().unwrap().starts_with(today), "{page}");
    // They are of their client.
    assert_eq!(house.lab.looks("/clients/admin/kmip-users"), none);
    house.destroys(&luis);
    assert_eq!(of(&house.lab.looks(path), "name"), ["marta"]);
}

#[test]
fn the_pages_of_the_users_have_each_once_whatever_is_made_meanwhile() {
    let house = House::new();
    let mut ids: Vec<_> = (0..2).map(|n| house.robot(&format!("u{n}"))).collect();
    // One that is destroyed does not count in a page, nor end the list.
    house.destroys(&house.robot("gone"));
    ids.extend((2..5).map(|n| house.robot(&format!("u{n}"))));
    let page = |cursor: &str| {
        let path = format!("/clients/house/kmip-users?limit=2{cursor}");
        house.lab.looks(&path)
    };
    let first = page("");
    assert_eq!(of(&first, "name"), ["u4", "u3"]);
    // One more is made, and the last one that was read is destroyed.
    house.robot("u5");
    house.destroys(&ids[3]);
    let cursor = next(&first).unwrap();
    let second = page(&format!("&cursor={cursor}"));
    assert_eq!(of(&second, "name"), ["u2", "u1"]);
    let third = page(&format!("&cursor={}", next(&second).unwrap()));
    assert_eq!((of(&third, "name"), next(&third)), (vec!["u0"], None));
    // A page that is as long as what there is has no other after it.
    let whole = house.lab.looks("/clients/house/kmip-users?limit=5");
    assert_eq!((items(&whole).len(), next(&whole)), (5, None));

    // A cursor is of its client and of its call.
    for other in ["admin/kmip-users", "house/tickets"] {
        let said = house
            .lab
            .asks("GET", &format!("/clients/{other}?limit=2&cursor={cursor}"));
        assert_eq!(said.code(), "bad_cursor", "{other}");
    }
    for call in ["kmip-users", "tickets"] {
        for limit in ["0", "201", "-1", "x"] {
            let said = house
                .lab
                .asks("GET", &format!("/clients/house/{call}?limit={limit}"));
            assert_eq!(said.code(), "bad_request", "{limit}");
        }
        let said = house
            .lab
            .asks("GET", &format!("/clients/house/{call}?cursor=00"));
        assert_eq!(said.code(), "bad_cursor");
    }
}

#[test]
fn a_ticket_is_there_while_it_would_be_taken() {
    let mut house = House::new();
    let path = "/clients/house/tickets";
    assert_eq!(house.lab.looks(path), json!({ "items": [], "next": null }));
    let twelve = LoginRequest {
        request_count: Some(12),
        ..LoginRequest::default()
    };
    house.logs_in(("eve", OF_EVE), &twelve);
    let page = house.lab.looks(path);
    let ends_at = items(&page)[0]["ends_at"].clone();
    let ticket = json!({
        "user": "eve", "certificate_sha256": "ab".repeat(32), "ends_at": ends_at,
        "requests_left": 12,
    });
    assert_eq!(page, json!({ "items": [ticket], "next": null }));
    let (soon, late) = (rfc3339(SystemTime::now()), SystemTime::now() + 2 * HOUR);
    let ends_at = ends_at.as_str().unwrap();
    assert!(*soon < *ends_at && *ends_at < *rfc3339(late), "{ends_at}");

    // Those that end first before. Not one that is over, that was used, of another
    // client, with another password, or of a user that is not there.
    house.keeps(1, 3 * HOUR, |_| {});
    house.keeps(2, 2 * HOUR, |ticket| ticket.uses_left = Some(1));
    house.keeps(3, 3 * HOUR, |ticket| ticket.uses_left = Some(0));
    house.keeps(4, Duration::ZERO, |_| {});
    house.keeps(5, 3 * HOUR, |ticket| ticket.client = "admin".to_owned());
    house.keeps(6, 3 * HOUR, |ticket| ticket.verifier = Some([6; 32]));
    house.keeps(7, 3 * HOUR, |ticket| {
        ticket.user = Some("nobody".to_owned())
    });
    house.keeps(8, 3 * HOUR, |ticket| {
        (ticket.user, ticket.verifier) = (None, None);
    });
    assert_eq!(house.tickets(""), (vec![0xAB, 2, 1], None));

    // That of a user KMIP made, until it is destroyed.
    let writers = house.group("writers");
    let marta = house.user("marta", &[&house.password()], &[&writers]);
    house.logs_in(("marta", MADE), &LoginRequest::default());
    let users = |house: &House| {
        let page = house.lab.looks(path);
        let users = items(&page).iter().map(|one| one["user"].to_string());
        users.collect::<BTreeSet<_>>()
    };
    let both = BTreeSet::from(["\"eve\"".to_owned(), "\"marta\"".to_owned()]);
    assert_eq!(users(&house), both);
    // Nor while one of the file has its name, who is the one that comes in.
    let also = |name: &'static str| {
        move |clients: &mut Clients| {
            let another = cheap_hash("another password");
            clients.add_user("house", name, another).unwrap();
        }
    };
    house.reads_again(also("marta"));
    assert_eq!(house.tickets(""), (vec![0xAB, 2, 1], None));
    house.reads_again(|_| {});
    assert_eq!(users(&house), both);
    house.destroys(&marta);
    assert_eq!(house.tickets(""), (vec![0xAB, 2, 1], None));
    // One that comes with a certificate of its own is itself all the same.
    house.robot("robot");
    house.keeps(10, 4 * HOUR, |ticket| {
        (ticket.user, ticket.verifier) = (Some("robot".to_owned()), None);
    });
    for besides in [None, Some("robot")] {
        house.reads_again(|clients| {
            if let Some(name) = besides {
                also(name)(clients);
            }
        });
        assert_eq!(
            house.tickets(""),
            (vec![0xAB, 2, 1, 10], None),
            "{besides:?}"
        );
    }

    // Those of eve, until she has another password.
    house.eve = cheap_hash(OF_EVE);
    house.reads_again(|_| {});
    assert_eq!(house.tickets(""), (vec![10], None));

    // Of a client with no users, that of nobody.
    house.keeps(9, HOUR, |ticket| {
        ticket.client = "by subject".to_owned();
        (ticket.user, ticket.verifier) = (None, None);
    });
    let page = house.lab.looks("/clients/by%20subject/tickets");
    assert_eq!(items(&page).len(), 1);
    assert_eq!(items(&page)[0]["user"], Value::Null);
}

#[test]
fn the_pages_of_the_tickets_have_each_once_also_if_they_end_together() {
    let house = House::new();
    for number in 0..53 {
        house.keeps(number, HOUR + Duration::from_secs(number.into()), |_| {});
    }
    // Those from 10 to 29 end at one moment, and so do those from 30 on.
    let together = "UPDATE tickets SET until = \
                    (SELECT until FROM tickets WHERE value = $1) \
                    WHERE value >= $1 AND value < $2";
    house.lab.catalogue.look(|client| {
        for (from, to) in [(10, 30), (30, 60)] {
            let ends: [Vec<u8>; 2] = [from, to].map(|number: u8| vec![number; 32]);
            client.execute(together, &[&ends[0], &ends[1]]).unwrap();
        }
    });
    // Unless it is said, 50.
    let (first, cursor) = house.tickets("");
    assert_eq!(first, (0..50).collect::<Vec<u8>>());
    let rest = house.tickets(&format!("?cursor={}", cursor.unwrap()));
    assert_eq!(rest, (vec![50, 51, 52], None));
    for limit in [1, 7, 53] {
        let (mut all, mut query) = (Vec::new(), format!("?limit={limit}"));
        loop {
            let (page, cursor) = house.tickets(&query);
            assert!(page.len() <= limit);
            all.extend(page);
            assert!(all.len() <= 53, "a page comes again: {all:?}");
            let Some(cursor) = cursor else { break };
            query = format!("?limit={limit}&cursor={cursor}");
        }
        assert_eq!(all, (0..53).collect::<Vec<u8>>(), "{limit}");
    }
}

#[test]
fn a_page_whose_tickets_are_of_nobody_now_says_where_to_go_on() {
    let house = House::new();
    for number in 1..=3 {
        house.keeps(number, HOUR, |ticket| ticket.verifier = Some([0; 32]));
    }
    house.keeps(4, 2 * HOUR, |_| {});
    let (none, cursor) = house.tickets("?limit=3");
    assert_eq!(none, [0; 0]);
    let rest = house.tickets(&format!("?limit=3&cursor={}", cursor.unwrap()));
    assert_eq!(rest, (vec![4], None));
}

/// Of a catalogue that is a copy, no ticket is taken until somebody accepts it.
#[test]
fn a_catalogue_that_was_restored_has_no_good_ticket() {
    let house = House::new();
    house.keeps(1, HOUR, |_| {});
    assert_eq!(house.tickets("").0, [1]);
    house.lab.catalogue.look(|client| {
        let moved = "UPDATE meta SET home = 'another place'";
        client.batch_execute(moved).unwrap();
    });
    house.lab.server.core.pass();
    assert!(house.lab.server.core.held().is_some());
    assert_eq!(house.tickets(""), (Vec::new(), None));
}

const ALL: [&str; 5] = [
    "/clients",
    "/clients/house",
    "/clients/house/kmip-users?limit=1",
    "/clients/house/tickets?limit=1",
    "/denied-certificates",
];

#[test]
fn with_the_catalogue_away_only_what_the_file_says_is_told() {
    let house = House::new();
    let mut browser = house.lab.console.signed_in(&house.lab.console.admin);
    house.lab.store.away(true);
    for path in ALL {
        let said = browser.asks("GET", &format!("/api/v1{path}"), &LOOKS, "");
        let said = said.expect("an answer");
        super::super::testing::fits("GET", path, said.status, &said.json());
        if ["/clients", "/denied-certificates"].contains(&path) {
            assert_eq!(said.status, 200, "{path}");
            continue;
        }
        let refused = (said.status, &*said.code());
        assert_eq!(refused, (503, "catalogue_unavailable"), "{path}");
    }
    house.lab.store.away(false);
    // The backend has nothing to say here.
    house.lab.plugin.set_away(true);
    for path in ALL {
        house.lab.looks(path);
    }
}

/// The ways a value could be in a text, also inside a cursor, which is in
/// hexadecimal what its call wrote.
fn forms(secret: &[u8]) -> Vec<String> {
    let base64 = encode_block(secret);
    let mut forms = vec![hex(secret), base64.trim_end_matches('=').to_owned()];
    forms.extend(std::str::from_utf8(secret).map(str::to_owned));
    let once_more: Vec<_> = forms.iter().map(|form| hex(form.as_bytes())).collect();
    forms.extend(once_more);
    let url = |form: &String| form.replace('+', "-").replace('/', "_");
    let url: Vec<_> = forms.iter().map(url).collect();
    forms.extend(url);
    forms.iter().map(|form| form.to_lowercase()).collect()
}

#[test]
fn no_answer_has_what_would_let_somebody_in() {
    let mut house = House::new();
    house.reads_again(|clients| clients.deny(Enrolment::Fingerprint([0xEF; 32])));
    let writers = house.group("writers");
    house.user("marta", &[&house.password()], &[&writers]);
    house.robot("robot");
    let tickets = [("eve", OF_EVE), ("marta", MADE)]
        .map(|user| house.logs_in(user, &LoginRequest::default()));

    // A session, as its browser has it.
    let console = &house.lab.console;
    let mut browser = console.browser(&console.admin);
    let user = json!({ "user": "ana", "password": WRITTEN.password }).to_string();
    let said = browser.asks("POST", "/api/v1/session", &CHANGES, &user);
    let said = said.unwrap();
    let cookie = said.header("Set-Cookie").unwrap();
    let session = cookie.split(['=', ';']).nth(1).unwrap().to_owned();
    assert_eq!(session.len(), 64);

    // What the catalogue has of the password that KMIP was told, and of the
    // tickets.
    let kept: Vec<Vec<u8>> = house.lab.catalogue.look(|client| {
        let kept = "SELECT public_part FROM objects WHERE public_part LIKE '%pbkdf2%'::bytea \
                    UNION ALL SELECT value FROM tickets UNION ALL SELECT verifier FROM tickets";
        let rows = client.query(kept, &[]).unwrap();
        rows.iter().map(|row| row.get(0)).collect()
    });
    assert_eq!(kept.len(), 5, "a hash, and two of each ticket");
    let key = console.admin.key_pem();
    let der = PKey::private_key_from_pem(&key).unwrap();
    let der = der.private_key_to_der().unwrap();
    let ec = PKey::private_key_from_pem(&key).unwrap().ec_key().unwrap();
    let mut secrets = vec![
        OF_EVE.as_bytes().to_vec(),
        MADE.as_bytes().to_vec(),
        WRITTEN.password.as_bytes().to_vec(),
        house.eve.text().into_bytes(),
        sha256(session.as_bytes()).to_vec(),
        session.into_bytes(),
        key,
        der,
        ec.private_key().to_vec(),
    ];
    secrets.extend(tickets.iter().map(|ticket| sha256(ticket).to_vec()));
    secrets.extend(tickets);
    secrets.extend(kept);
    // The parts of a hash of a password too: its salt and what was derived.
    for hash in secrets.clone() {
        if let Ok(hash) = String::from_utf8(hash)
            && hash.contains("pbkdf2")
        {
            let parts = hash.split(['$', ':']).filter(|part| part.len() > 15);
            secrets.extend(parts.map(|part| part.as_bytes().to_vec()));
        }
    }

    let mut told = String::new();
    for path in ALL {
        let mut cursor = String::new();
        // No list here has more pages.
        for page in 0.. {
            assert!(page < 9, "{path} has no end");
            let said = house.lab.looks(&format!("{path}{cursor}"));
            told += &said.to_string().to_lowercase();
            // What a cursor has in the clear is looked for too.
            let Some(next) = next(&said) else { break };
            cursor = format!("&cursor={next}");
        }
    }
    for path in ["/clients/nobody", "/clients/house/tickets?cursor=00"] {
        told += &house
            .lab
            .asks("GET", path)
            .json()
            .to_string()
            .to_lowercase();
    }
    // What was looked for in was there.
    for there in ["\"marta\"", "\"robot\"", "\"eve\"", &"ef".repeat(32)] {
        assert!(told.contains(there), "{there}");
    }
    assert!(!told.contains("pbkdf2"));
    for (number, secret) in secrets.iter().enumerate() {
        for form in forms(secret) {
            assert!(!told.contains(&form), "the secret {number} is told");
        }
    }
}

#[test]
fn the_line_of_a_call_about_a_client_says_which() {
    let house = House::new();
    for path in ["", "/kmip-users", "/tickets"] {
        house.lab.asks("GET", &format!("/clients/house{path}"));
    }
    house.lab.asks("GET", &format!("/clients/{ODD_IN_A_PATH}"));
    let nobody = house.lab.asks("GET", "/clients/what-somebody-sent");
    assert_eq!(nobody.code(), "not_found");
    house.lab.asks("GET", "/clients");
    let lines = "SELECT concat_ws(' ', client, user_name, operation, outcome) FROM audit \
                 WHERE operation LIKE 'console: get%' OR operation LIKE 'console: list%' ORDER BY seq";
    let lines = house.lab.catalogue.look(|client| client.query(lines, &[]));
    let lines = lines.unwrap();
    let said: Vec<String> = lines.iter().map(|line| line.get(0)).collect();
    assert_eq!(
        said,
        [
            "admin ana console: getClient success: of the client \"house\"",
            &*format!("admin ana console: getClient success: of the client {ODD:?}"),
            "admin ana console: getClient success: of a client that is not there",
        ]
    );
}

/// The name of a client is of one in the server: it says the tenant that its users and
/// its tickets are looked for in.
#[test]
fn a_client_of_another_tenant_is_shown_with_what_is_of_that_one() {
    let mut house = House::new();
    add_tenant(&*house.lab.store, "acme").unwrap();
    house.robot("before");
    house.logs_in(("eve", OF_EVE), &LoginRequest::default());
    let has = |house: &House| {
        let users = house.lab.looks("/clients/house/kmip-users");
        let names: Vec<_> = of(&users, "name").into_iter().map(str::to_owned).collect();
        (names, house.tickets("").0.len())
    };
    assert_eq!(has(&house), (vec!["before".to_owned()], 1));
    assert_eq!(house.lab.looks("/session")["tenants"], json!(["default"]));
    house.reads_again(|clients| clients.put_in("house", "acme"));
    let tenants = ["default", "acme", "default", "default"];
    assert_eq!(of(&house.lab.looks("/clients"), "tenant"), tenants);
    assert_eq!(house.lab.looks("/clients/house")["tenant"], "acme");
    // The session says which there are, of the file: also with the catalogue away.
    let mut browser = house.lab.console.signed_in(&house.lab.console.admin);
    house.lab.store.away(true);
    let session = browser.session().json();
    house.lab.store.away(false);
    assert_eq!(session["tenants"], json!(["default", "acme"]));
    assert_eq!(has(&house), (vec![], 0));
    house.robot("after");
    house.logs_in(("eve", OF_EVE), &LoginRequest::default());
    assert_eq!(has(&house), (vec!["after".to_owned()], 1));
}

/// Each group of a user is looked up: a page of users with many has fewer of them.
#[test]
fn a_page_of_users_with_many_groups_ends_before_it_is_full() {
    let house = House::new();
    let groups: Vec<_> = (0..350).map(|n| house.group(&format!("g{n}"))).collect();
    let groups: Vec<_> = groups.iter().map(String::as_str).collect();
    for number in 0..4 {
        house.user(&format!("u{number}"), &[&house.password()], &groups);
    }
    let path = "/clients/house/kmip-users?limit=200";
    let first = house.lab.looks(path);
    assert_eq!(of(&first, "name"), ["u3", "u2"]);
    let second = house
        .lab
        .looks(&format!("{path}&cursor={}", next(&first).unwrap()));
    assert_eq!(
        (of(&second, "name"), next(&second)),
        (vec!["u1", "u0"], None)
    );
}
