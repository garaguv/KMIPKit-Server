//! The trail as the page asks for it, its chain, and the check of the whole of it.

use std::time::Instant;

use kmipkit::Version;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::objects::{KeyMaterial, KeyValue, ManagedObject};
use kmipkit::protocol::operations::{
    CreateRequest, CreateResponse, GetRequest, GetResponse, Payload,
};
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, ObjectType, Operation};
use kmipkit::ttlv;
use kmipkit_plugin::Client;
use kmipkit_server_core::core::Settings;
use kmipkit_server_core::door::testing::{Desk, cheap_hash};
use kmipkit_server_core::door::{Clients, WrittenPermissions};
use kmipkit_server_core::store::{AuditLine, ObjectId};

use super::super::testing::{Lab, fits};
use super::*;
use crate::audit::{Outside, Trail};
use crate::console::tests::{CHANGES, LOOKS, WRITTEN};

/// Lines of `paged`, each with its number as its operation.
fn writes(lab: &Lab, count: u32) {
    let line = |number: u32| AuditLine {
        request: RequestId([7; 16]),
        client: Some("paged".to_owned()),
        user: None,
        door: Some("tls ttlv".to_owned()),
        operation: number.to_string(),
        object: Some(ObjectId("a key & más".to_owned())),
        outcome: None,
    };
    let lines: Vec<_> = (0..count).map(line).collect();
    let mut transaction = lab.store.begin().unwrap();
    transaction.audit("default", &lines).unwrap();
    transaction.commit().unwrap();
}

fn chains(lab: &Lab) {
    while lab.store.chain_audit(1000).unwrap() > 0 {}
}

/// All of a list, page by page.
fn all_of(lab: &Lab, query: &str) -> Vec<Value> {
    let (mut items, mut cursor) = (Vec::new(), String::new());
    for _ in 0..50 {
        let page = lab.looks(&format!("/audit?{query}{cursor}"));
        items.extend(page["items"].as_array().unwrap().clone());
        match page["next"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => return items,
        }
    }
    panic!("{query}: it has no end")
}

#[test]
fn a_line_is_given_as_it_was_written() {
    let lab = Lab::new();
    writes(&lab, 1);
    chains(&lab);
    let page = lab.looks("/audit?client=paged");
    assert_eq!(
        (&page["next"], page["items"].as_array().unwrap().len()),
        (&json!(null), 1)
    );
    let columns = "SELECT seq, place, to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), \
                   encode(line_hash, 'hex'), encode(hash, 'hex') FROM audit WHERE client = 'paged'";
    let row = lab
        .catalogue
        .look(|client| client.query_one(columns, &[]))
        .unwrap();
    let written = json!({
        "number": row.get::<_, i64>(0),
        "place": row.get::<_, i64>(1),
        "at": row.get::<_, String>(2),
        "tenant": "default",
        "request": "07".repeat(16),
        "client": "paged",
        "user": null,
        "door": "tls ttlv",
        "operation": "0",
        "object": "a key & más",
        "outcome": null,
        "line_hash": row.get::<_, String>(3),
        "hash": row.get::<_, String>(4),
    });
    assert_eq!(page["items"][0], written);

    // To read the trail writes nothing in it, and the newest is of who signed in, which waits
    // for its place.
    let page = lab.looks("/audit?limit=1");
    let newest = &page["items"][0];
    assert_eq!(newest["operation"], "console: signIn");
    assert_eq!(
        (&newest["client"], &newest["user"]),
        (&json!("admin"), &json!("ana"))
    );
    assert_eq!(
        (&newest["place"], &newest["hash"]),
        (&json!(null), &json!(null))
    );
    assert_eq!(
        (&page["looked_at"], &page["back_to"]),
        (&json!(1), &newest["at"])
    );
}

#[test]
fn the_pages_have_every_line_once() {
    let lab = Lab::new();
    writes(&lab, 130);
    let expected: Vec<_> = (0..130)
        .rev()
        .map(|number| json!(number.to_string()))
        .collect();
    for query in [
        "client=paged",
        "client=paged&limit=7",
        "object=a%20key%20%26%20m%C3%A1s",
    ] {
        let read: Vec<_> = all_of(&lab, query)
            .iter()
            .map(|line| line["operation"].clone())
            .collect();
        assert_eq!(read, expected, "{query}");
    }
}

#[test]
fn each_filter_is_asked_for_by_its_name() {
    let lab = Lab::new();
    writes(&lab, 3);
    let one = all_of(&lab, "client=paged&operation=1");
    let at = one[0]["at"].as_str().unwrap().to_owned();
    let request = "07".repeat(16);
    for (query, found) in [
        ("client=paged".to_owned(), 3),
        ("client=page".to_owned(), 0),
        ("client=paged&tenant=default".to_owned(), 3),
        ("client=paged&tenant=acme".to_owned(), 0),
        (
            "tenant=default&object=a%20key%20%26%20m%C3%A1s".to_owned(),
            3,
        ),
        ("tenant=acme&object=a%20key%20%26%20m%C3%A1s".to_owned(), 0),
        ("operation=2".to_owned(), 1),
        ("object=a%20key%20%26%20m%C3%A1s".to_owned(), 3),
        (format!("request={request}"), 3),
        ("client=paged&user=ana".to_owned(), 0),
        ("client=paged&result=intention".to_owned(), 3),
        ("client=paged&result=success".to_owned(), 0),
        (format!("client=paged&from={at}"), 2),
        (format!("client=paged&to={at}"), 1),
        (format!("client=paged&from={at}&to={at}"), 0),
        ("client=paged&from=2999-01-01T00:00:00Z".to_owned(), 0),
        ("client=paged&to=1999-01-01T00:00:00Z".to_owned(), 0),
        ("client=paged%27%20OR%20%271%27%3D%271".to_owned(), 0),
    ] {
        assert_eq!(all_of(&lab, &query).len(), found, "{query}");
    }
    assert!(!all_of(&lab, "user=ana&result=success").is_empty());

    for (query, field) in [
        ("result=Success", "result"),
        ("request=07", "request"),
        ("request=0707070707070707070707070707070G", "request"),
        ("request=%2B7070707070707070707070707070707", "request"),
        ("request=ABABABABABABABABABABABABABABABAB", "request"),
        ("from=yesterday", "from"),
        ("to=infinity", "to"),
        ("from=2026-02-30T00:00:00Z", "from"),
        ("from=2026-12-27", "from"),
        ("to=99999-12-27T00:00:00Z", "to"),
        ("limit=0", "limit"),
    ] {
        let said = lab.asks("GET", &format!("/audit?{query}"));
        assert_eq!(
            (said.status, said.code()),
            (400, "bad_request".to_owned()),
            "{query}"
        );
        assert_eq!(said.json()["errors"][0]["path"], field, "{query}");
    }
    assert_eq!(lab.asks("GET", "/audit?Tenant=x").code(), "bad_request");
    // A cursor is of its question.
    let page = lab.looks("/audit?client=paged&limit=1");
    let next = page["next"].as_str().unwrap();
    for query in [
        format!("client=other&limit=1&cursor={next}"),
        "cursor=3130".to_owned(),
    ] {
        assert_eq!(
            lab.asks("GET", &format!("/audit?{query}")).code(),
            "bad_cursor"
        );
    }
}

#[test]
fn a_time_of_the_query_is_one_of_rfc_3339() {
    let after = |micros| Some(UNIX_EPOCH + Duration::from_micros(micros));
    for (text, read) in [
        ("1970-01-01T00:00:01Z", after(1_000_000)),
        ("1970-01-01T00:00:01.5Z", after(1_500_000)),
        ("1970-01-01T00:00:01.0000019Z", after(1_000_001)),
        ("1970-01-01T02:00:01.25+02:00", after(1_250_000)),
        (
            "1969-12-31T23:59:59.75Z",
            UNIX_EPOCH.checked_sub(Duration::from_millis(250)),
        ),
        (
            "0001-01-01T00:00:00Z",
            UNIX_EPOCH.checked_sub(Duration::from_secs(62_135_596_800)),
        ),
        ("1970-01-01T00:00:01", None),
        ("1970-01-01T00:00:01.Z", None),
        ("1970-13-01T00:00:01Z", None),
        ("-0001-01-01T00:00:00Z", None),
        ("292277026596-01-01T00:00:00Z", None),
        ("$NOW", None),
        ("0x000000006592008a", None),
        ("", None),
    ] {
        assert_eq!(time(text), read, "{text}");
    }
}

#[test]
fn the_chain_says_where_it_ends_and_whether_it_is_sent() {
    let lab = Lab::with(Settings {
        audit_refuse_after: Some(Duration::from_secs(300)),
        ..Settings::default()
    });
    writes(&lab, 4);
    chains(&lab);
    let head = lab.store.audit_head().unwrap();
    let told = lab.looks("/audit/chain");
    let expected = json!({
        "place": 4,
        "hash": hex(&head.hash),
        // The sign-in and the question.
        "waiting": 2,
        "has_key": false,
        "sent": null,
        "failing": null,
        "stops_the_server": false,
        "refuse_after_seconds": 300,
    });
    assert_eq!(told, expected);

    // One with a key that sends its lines, to where there is and to where there is not.
    let program = std::env::current_exe().unwrap();
    let good = program.with_file_name(format!("{}-sent", lab.catalogue.config().schema));
    let nowhere = good.join("nowhere");
    let sends = |to: Outside| {
        let (core, store) = (&lab.server.core, &lab.server.store);
        let trail = Trail::new(Arc::clone(store), Some(to));
        while trail.pass(|| ()) {}
        let key = AuditKey::from_hex(&"0b".repeat(32)).unwrap();
        let told = chain(core, store, &trail, &key).unwrap();
        fits("GET", "/audit/chain", 200, &told);
        told
    };
    let told = sends(Outside::File(nowhere.clone()));
    let nowhere = nowhere.to_str().unwrap();
    assert_eq!(told["sent"], json!({ "to": nowhere, "up_to": 0 }));
    assert!(
        told["failing"]
            .as_str()
            .unwrap()
            .contains("cannot be sent out")
    );
    let told = sends(Outside::File(good.clone()));
    std::fs::remove_file(&good).unwrap();
    assert_eq!(
        told["sent"],
        json!({ "to": good.to_str().unwrap(), "up_to": told["place"] })
    );
    assert_eq!(
        (&told["failing"], &told["has_key"]),
        (&json!(null), &json!(true))
    );
    let trail = Trail::new(Arc::clone(&lab.server.store), Some(Outside::Stdout));
    assert_eq!(trail.sends_to().as_deref(), Some("stdout"));
}

#[test]
fn the_comparison_is_that_of_the_status() {
    let lab = Lab::new();
    assert_eq!(lab.looks("/comparison")["last"], json!(null));
    let never = AtomicBool::new(false);
    assert!(lab.server.core.compare_now(&never));
    let told = lab.looks("/comparison");
    assert_eq!(told["last"]["found"]["gone"], 0);
    // Without when it ended: it is counted back from now, and may differ in a second.
    let status = lab.looks("/status");
    assert_eq!(told["last"]["found"], status["comparison"]["last"]["found"]);
    assert_eq!(told["failed"], json!(null));
    // The last that got to its end is still that one.
    lab.plugin.set_away(true);
    assert!(!lab.server.core.compare_now(&never));
    let told = lab.looks("/comparison");
    assert_eq!(told["last"]["found"]["gone"], 0);
    assert!(told["failed"].is_string(), "{told}");
}

/// Asks for a check, and waits for its end.
fn checks(lab: &Lab) -> Value {
    let begun = lab.asks_with("POST", "/audit/verification", "{}");
    assert_eq!(begun.status, 202, "{}", begun.json());
    assert_eq!(
        (&begun.json()["state"], &begun.json()["lines"]),
        (&json!("running"), &json!(0))
    );
    ends(lab);
    let told = lab.looks("/audit/verification");
    assert_eq!(told["by"], json!({ "client": "admin", "user": "ana" }));
    assert!(told["ended_at"].as_str() >= told["started_at"].as_str());
    told
}

fn waits(what: &str, is_it: impl Fn() -> bool) {
    let began = Instant::now();
    while !is_it() {
        assert!(began.elapsed() < Duration::from_secs(30), "{what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn ends(lab: &Lab) {
    waits("the end of the check", || {
        lab.server.under_way.lock().unwrap().is_empty()
    });
}

#[test]
fn a_check_says_whether_the_chain_is_what_was_written() {
    let lab = Lab::new();
    let never = lab.looks("/audit/verification");
    assert_eq!(
        (&never["state"], &never["by"]),
        (&json!("never"), &json!(null))
    );

    writes(&lab, 1200);
    chains(&lab);
    let head = lab.store.audit_head().unwrap();
    let told = checks(&lab);
    assert_eq!(
        (&told["state"], &told["why"]),
        (&json!("fits"), &json!(null))
    );
    assert_eq!(
        (&told["lines"], &told["place"]),
        (&json!(head.place), &json!(head.place))
    );
    assert_eq!(
        (&told["hash"], &told["has_key"]),
        (&json!(hex(&head.hash)), &json!(false))
    );

    // One changed, and the first that does not fit is said. Then one taken out before.
    let sql = |text: &str| lab.catalogue.client().batch_execute(text).unwrap();
    sql("UPDATE audit SET client = 'eve' WHERE place = 1100");
    let told = checks(&lab);
    let why = told["why"].as_str().unwrap();
    assert!(
        told["state"] == "broken" && why.starts_with("line 1100 was changed"),
        "{told}"
    );
    sql("DELETE FROM audit WHERE place = 30");
    let told = checks(&lab);
    let why = told["why"].as_str().unwrap();
    assert!(
        told["state"] == "broken" && why.starts_with("line 30 is missing"),
        "{told}"
    );
}

#[test]
fn one_check_at_a_time_which_says_how_far_it_is_and_ends_with_the_server() {
    let lab = Lab::new();
    writes(&lab, 2500);
    chains(&lab);
    lab.store.pieces_of_the_chain(1);
    for body in ["", "[]", "{\"files\":[]}"] {
        let said = lab.asks_with("POST", "/audit/verification", body);
        assert_eq!(
            (said.status, said.code()),
            (400, "bad_request".to_owned()),
            "{body:?}"
        );
    }
    let begun = lab.asks_with("POST", "/audit/verification", "{}").json();
    let lines = || lab.server.verification.told()["lines"].clone();
    waits("the first piece", || lines() == 1000);
    // The rest of the server goes on meanwhile, with the catalogue too.
    let told = lab.looks("/audit/verification");
    assert_eq!(
        (&told["state"], &told["lines"]),
        (&json!("running"), &json!(1000))
    );
    assert_eq!(
        (&told["place"], &told["ended_at"]),
        (&json!(2500), &json!(null))
    );
    assert_eq!(told["started_at"], begun["started_at"]);
    assert_eq!(
        lab.looks("/status")["under_way"],
        json!(["audit_verification"])
    );
    let said = lab.asks_with("POST", "/audit/verification", "{}");
    assert_eq!((said.status, said.code()), (409, "busy".to_owned()));
    assert_eq!(lab.server.verification.told(), told);

    // The server is told to stop.
    lab.server.verification.stop.store(true, Ordering::SeqCst);
    lab.store.pieces_of_the_chain(1);
    ends(&lab);
    let told = lab.server.verification.told();
    assert_eq!(
        (&told["state"], &told["lines"]),
        (&json!("unread"), &json!(2000))
    );
    assert_eq!(told["why"], "it was told to stop");
}

#[test]
fn with_the_catalogue_away_nothing_is_answered_and_a_check_says_that_nobody_knows() {
    let lab = Lab::new();
    writes(&lab, 1500);
    chains(&lab);
    lab.store.pieces_of_the_chain(1);
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let begun = browser
        .asks("POST", "/api/v1/audit/verification", &CHANGES, "{}")
        .unwrap();
    assert_eq!(begun.status, 202);
    waits("the first piece", || {
        lab.server.verification.told()["lines"] == 1000
    });
    lab.store.away(true);
    for (method, path) in [
        ("GET", "/audit"),
        ("GET", "/audit/chain"),
        ("GET", "/audit/verification"),
        ("POST", "/audit/verification"),
        ("GET", "/comparison"),
    ] {
        let (headers, body) = match method {
            "GET" => (&LOOKS[..], ""),
            _ => (&CHANGES[..], "{}"),
        };
        let said = browser
            .asks(method, &format!("/api/v1{path}"), headers, body)
            .unwrap();
        fits(method, path, said.status, &said.json());
        assert_eq!(
            (said.status, said.code()),
            (503, "catalogue_unavailable".to_owned()),
            "{path}"
        );
    }
    lab.store.pieces_of_the_chain(u64::MAX);
    ends(&lab);
    lab.store.away(false);
    let told = lab.looks("/audit/verification");
    assert_eq!(told["state"], "unread");
    assert!(
        told["why"].as_str().unwrap().contains("away on purpose"),
        "{told}"
    );

    // It goes away between the line of the call and what the call reads.
    lab.store.away(true);
    let (server, key) = (&lab.server, AuditKey::default());
    let told = chain(&server.core, &*server.store, &server.trail, &key);
    assert_eq!(told.unwrap_err().code, "catalogue_unavailable");
}

#[test]
fn a_check_that_falls_has_ended() {
    let lab = Lab::new();
    checks(&lab);
    lab.server.verification.last().as_mut().unwrap().ended = None;
    assert_eq!(lab.server.verification.told()["state"], "running");
    lab.server.verification.ends(|| panic!("on purpose"));
    let told = lab.looks("/audit/verification");
    assert_eq!(told["state"], "unread");
    assert_eq!(told["why"], "the server failed: its log says why");
}

/// A key is made and given by KMIP, and wrong passwords are sent by the two doors, one
/// of them as the name of a user, which is a mistake that people make.
#[test]
fn no_secret_is_in_any_answer() {
    const WRONG: &str = "not the password, and a secret all the same";
    const OF_KMIP: &str = "the password of a user of KMIP";
    let lab = Lab::new();
    let desk = {
        let mut clients = Clients::default();
        clients.add_user("app", "leo", cheap_hash(OF_KMIP)).unwrap();
        let mut permissions = WrittenPermissions::default();
        permissions.allow("app", vec![Operation::Create, Operation::Get]);
        let core = Box::new(Arc::clone(&lab.server.core));
        Desk::with_users(clients, Box::new(permissions), core)
    };
    let version = Version::V2_1;
    let asks = |user: &str, password: &str, item: RequestBatchItem| {
        let mut request = RequestMessage::new(version, vec![item]);
        request
            .header
            .credentials
            .push(Credential::UsernameAndPassword {
                username: user.to_owned(),
                password: Some(password.into()),
            });
        let bytes = ttlv::encode(&request.encode().unwrap()).unwrap();
        let client = Client::new("app", [7; 32], "CN=a client", "CN=the authority");
        let answer = desk.answer(&client, &bytes);
        let mut answer = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
        answer.batch_items.remove(0).payload
    };
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let create = CreateRequest {
        object_type: ObjectType::SymmetricKey.into(),
        attributes: vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            Attribute::CryptographicLength(256),
            Attribute::CryptographicUsageMask(usage),
        ],
        protection_storage_masks: None,
    };
    let create = || RequestBatchItem::new(Operation::Create, create.encode(version).unwrap());
    assert!(asks("leo", WRONG, create()).is_none());
    assert!(asks(WRONG, OF_KMIP, create()).is_none());
    let made = asks("leo", OF_KMIP, create()).expect("a key");
    let id = CreateResponse::decode(&made, version)
        .unwrap()
        .unique_identifier;
    let Identifier::Id(name) = id.clone() else {
        panic!("no identifier: {id:?}")
    };
    let get = GetRequest {
        unique_identifier: Some(id),
        ..GetRequest::default()
    };
    let get = RequestBatchItem::new(Operation::Get, get.encode(version).unwrap());
    let given = asks("leo", OF_KMIP, get).expect("its material");
    let given = GetResponse::decode(&given, version).unwrap().object;
    let ManagedObject::SymmetricKey(key) = given else {
        panic!("another object")
    };
    let Some(KeyValue::Plain {
        key_material: KeyMaterial::Bytes(material),
        ..
    }) = key.key_value
    else {
        panic!("another material")
    };
    assert_eq!(material.len(), 32);
    let kept = "SELECT key_ref FROM objects WHERE id = $1";
    let kept = lab
        .catalogue
        .look(|client| client.query_one(kept, &[&name]));
    let kept: Vec<u8> = kept.unwrap().get(0);

    let mut browser = lab.console.browser(&lab.console.admin);
    for (user, password) in [("ana", WRONG), (WRONG, "x")] {
        let body = json!({ "user": user, "password": password }).to_string();
        let said = browser
            .asks("POST", "/api/v1/session", &CHANGES, &body)
            .unwrap();
        assert_eq!(said.code(), "wrong_user_or_password");
    }
    let body = json!({ "user": "ana", "password": WRITTEN.password }).to_string();
    let said = browser
        .asks("POST", "/api/v1/session", &CHANGES, &body)
        .unwrap();
    let cookie = said.header("Set-Cookie").unwrap();
    let token = cookie.split(['=', ';']).nth(1).unwrap();
    assert_eq!(token.len(), 64);

    chains(&lab);
    let lines = all_of(&lab, "limit=200");
    let has = |what: [&str; 3]| {
        let mut all = lines.iter();
        all.any(|line| [&line["operation"], &line["user"], &line["outcome"]] == what)
    };
    assert!(
        has(["Create", "leo", "success"]) && has(["Get", "leo", "success"]),
        "{lines:#?}"
    );
    assert!(has([
        "console: signIn",
        "ana",
        "failed: wrong_user_or_password"
    ]));
    assert!(has([
        "console: signIn",
        "(unknown)",
        "failed: wrong_user_or_password"
    ]));
    let mut answers = json!([lines, checks(&lab)]).to_string();
    for path in ["/audit/chain", "/comparison"] {
        answers += &lab.looks(path).to_string();
    }
    for secret in [
        &material[..],
        &kept,
        WRONG.as_bytes(),
        OF_KMIP.as_bytes(),
        WRITTEN.password.as_bytes(),
        token.as_bytes(),
    ] {
        let written = [
            String::from_utf8_lossy(secret).into_owned(),
            hex(secret),
            hex(secret).to_uppercase(),
            openssl::base64::encode_block(secret),
        ];
        for text in written {
            assert!(!answers.contains(&text), "a secret is in an answer: {text}");
        }
    }
}
