//! The frame over TLS, with the small calls of the tests of the console and an audit
//! trail that is a list.

use std::sync::atomic::Ordering;

use super::super::tests::{Browser, CHANGES, LOOKS, Lab, Said, WRITTEN, Written};
use super::*;

/// How many calls were performed.
fn done(lab: &Lab) -> usize {
    lab.things.0.load(Ordering::SeqCst)
}

impl Browser {
    fn looks_at(&mut self, path: &str) -> Said {
        let said = self.asks("GET", &format!("/api/v1{path}"), &LOOKS, "");
        said.expect("an answer")
    }

    fn posts(&mut self, path: &str) -> Said {
        let said = self.asks("POST", &format!("/api/v1{path}"), &CHANGES, "{}");
        said.expect("an answer")
    }
}

#[test]
fn a_call_is_found_by_its_path_and_its_method() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    // What is in the path is split before it is decoded, and a plus is a plus.
    for (written, id) in [
        ("a", "a"),
        ("a%2Fb%20c+d", "a/b c+d"),
        ("%C3%B1", "\u{f1}"),
        ("..", ".."),
        (&"x".repeat(1024), &*"x".repeat(1024)),
    ] {
        let said = browser.looks_at(&format!("/things/{written}"));
        assert_eq!((said.status, &said.json()["id"]), (200, &json!(id)));
        assert_eq!(said.json()["who"], json!(["admin", "ana"]));
        assert_eq!(said.header("Cache-Control"), Some("no-store"));
        assert_eq!(said.header("Content-Type"), Some("application/json"));
    }
    let before = done(&lab);
    for path in ["%2", "%zz", "%+1", "%FF", "a%00", &"x".repeat(1025)] {
        let said = browser.looks_at(&format!("/things/{path}"));
        assert_eq!(said.code(), "bad_request", "{path}");
        assert_eq!(said.json()["errors"][0]["path"], "id");
    }
    for path in [
        "",
        "/",
        "/things/",
        "/things/a/b",
        "/things/a/",
        "//things",
        "/%74hings",
        "/Things",
    ] {
        assert_eq!(browser.looks_at(path).code(), "no_such_call", "{path}");
    }
    assert_eq!(done(&lab), before);
    // By another method: which there are.
    for (method, path, allow) in [
        ("POST", "/things", "GET, HEAD"),
        ("DELETE", "/things/a", "GET, HEAD, POST"),
        ("GET", "/kmip/operations/Ping", "POST"),
    ] {
        let said = browser
            .asks(method, &format!("/api/v1{path}"), &CHANGES, "")
            .unwrap();
        assert_eq!(said.code(), "method_not_allowed", "{method} {path}");
        assert_eq!(said.header("Allow"), Some(allow), "{method} {path}");
    }
    // A look with HEAD is one, and has no body.
    let head = browser
        .asks("HEAD", "/api/v1/things/a", &LOOKS, "")
        .unwrap();
    assert_eq!((head.status, done(&lab)), (200, before + 1));
    // It has another status when the call says so.
    assert_eq!(browser.posts("/things/a").status, 202);
    // And who has not signed in is not told which there are.
    let mut stranger = lab.browser(&lab.admin);
    for path in ["/things", "/none"] {
        assert_eq!(stranger.looks_at(path).code(), "not_signed_in");
        assert_eq!(stranger.posts(path).code(), "not_signed_in");
    }
}

/// The page asks so, by itself, whether this server does a call of the contract.
#[test]
fn whether_there_is_a_call_is_asked_with_no_line_and_does_not_prolong_the_session() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    let idle = |browser: &mut Browser| {
        let session = browser.session().json();
        session["ends_in"]["idle_seconds"].as_u64().unwrap()
    };
    let before = (lab.trail.lines(), done(&lab));
    std::thread::sleep(std::time::Duration::from_millis(2100));
    for (path, status, code) in [
        ("/nothing", 404, "no_such_call"),
        ("/things", 405, "method_not_allowed"),
        ("/kmip/operations/Ping", 405, "method_not_allowed"),
    ] {
        let said = browser.asks("PUT", &format!("/api/v1{path}"), &CHANGES, "");
        let said = said.expect("an answer");
        assert_eq!((said.status, &*said.code()), (status, code), "{path}");
    }
    assert_eq!((lab.trail.lines(), done(&lab)), before);
    // It has gone on since the sign-in, 900 seconds less these two.
    let left = idle(&mut browser);
    assert!(left <= 897, "{left}");
    // It is for who has signed in, and for the page of the console alone.
    let mut stranger = lab.browser(&lab.admin);
    for path in ["/api/v1/nothing", "/api/v1/things"] {
        let said = stranger.asks("PUT", path, &CHANGES, "").expect("an answer");
        assert_eq!(said.code(), "not_signed_in", "{path}");
        let said = browser.asks("PUT", path, &LOOKS, "").expect("an answer");
        assert_eq!(said.code(), "not_from_the_console", "{path}");
    }
    browser.looks_at("/things");
    assert!(idle(&mut browser) > left);
}

/// Its body is of the size of any other, nobody looks at what it has, and nothing of it
/// is left.
#[test]
fn what_comes_with_a_put_is_looked_at_by_nobody() {
    const MOST: usize = 4000;
    let lab = Lab::with(|limits| limits.max_request_bytes = MOST, |_| {});
    let mut browser = lab.signed_in(&lab.admin);
    let before = (lab.trail.lines(), done(&lab));
    let secret = "what-somebody-sent";
    let body = secret.repeat(MOST / secret.len());
    for (path, code) in [
        ("/nothing", "no_such_call"),
        ("/things/a", "method_not_allowed"),
    ] {
        let said = browser.asks("PUT", &format!("/api/v1{path}"), &CHANGES, &body);
        let said = said.expect("an answer");
        assert_eq!(said.code(), code);
        assert!(!said.text().contains(secret));
    }
    let large = "x".repeat(MOST + 1);
    let said = browser.asks("PUT", "/api/v1/nothing", &CHANGES, &large);
    assert_eq!(said.expect("an answer").code(), "too_large");
    assert_eq!((lab.trail.lines(), done(&lab)), before);
}

#[test]
fn a_query_is_read_by_the_names_of_the_call_and_in_one_way() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    for (query, name) in [
        ("", json!(null)),
        ("?", json!(null)),
        ("?name=a", json!("a")),
        ("?name=a+b%20c%2Bd", json!("a+b c+d")),
        ("?n%61me=%26%3D=", json!("&==")),
    ] {
        let said = browser.looks_at(&format!("/things/a{query}"));
        assert_eq!(said.json()["name"], name, "{query}");
    }
    let before = (done(&lab), lab.trail.lines());
    for (query, at, why) in [
        ("?name", Some("name"), "is empty"),
        ("?name=", Some("name"), "is empty"),
        ("?name=a&name=a", Some("name"), "is there twice"),
        ("?name=%F1", Some("name"), CANNOT_BE_READ),
        ("?name=%4", Some("name"), CANNOT_BE_READ),
        ("?name=a%00", Some("name"), CANNOT_BE_READ),
        (
            "?Name=a",
            None,
            "there is a parameter this call does not have",
        ),
        (
            "?name=a&",
            None,
            "there is a parameter this call does not have",
        ),
        (
            "?limit=1",
            None,
            "there is a parameter this call does not have",
        ),
    ] {
        let said = browser.looks_at(&format!("/things/a{query}"));
        assert_eq!(said.code(), "bad_request", "{query}");
        assert_eq!(said.json()["errors"], json!([{ "path": at, "why": why }]));
    }
    // Nothing was asked for: nothing is done, nor said that it was.
    assert_eq!((done(&lab), lab.trail.lines()), before);
}

#[test]
fn a_call_has_its_line_before_anything_is_done() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    assert_eq!(browser.looks_at("/things").status, 200);
    assert_eq!(browser.looks_at("/things/a%20b").status, 200);
    assert_eq!(browser.looks_at("/things/none").code(), "not_found");
    assert_eq!(browser.looks_at("/quiet").status, 200);
    assert_eq!(browser.looks_at("/another").code(), "no_such_call");
    let lines = [
        "admin ana signIn success",
        "admin ana listThings success",
        "admin ana getThing a b success",
        "admin ana getThing none success",
    ];
    assert_eq!(lab.trail.lines(), lines);
    // What cannot be audited is not done. What leaves no line is.
    lab.trail.away.store(true, Ordering::SeqCst);
    let before = done(&lab);
    for path in ["/things", "/things/a"] {
        let said = browser.looks_at(path);
        assert_eq!(
            (said.status, said.code().as_str()),
            (503, "catalogue_unavailable")
        );
        let detail = "the catalogue is not available, and what cannot be audited is refused: away";
        assert_eq!(said.json()["detail"], detail);
    }
    assert_eq!(browser.posts("/things/a").code(), "catalogue_unavailable");
    assert_eq!(done(&lab), before);
    assert_eq!(browser.looks_at("/quiet").status, 200);
    // Each is counted by its name.
    let counted: Vec<_> = lab.requests.results().collect();
    for one in [
        ("listThings", "success", 1),
        ("getThing", "not_found", 1),
        ("watchThings", "success", 2),
        ("changeThing", "catalogue_unavailable", 1),
    ] {
        assert!(counted.contains(&one), "{one:?}: {counted:?}");
    }
}

#[test]
fn a_call_that_finds_one_thing_has_its_line_when_it_is_known_and_before_the_answer() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    assert_eq!(browser.looks_at("/found/a").status, 200);
    assert_eq!(browser.looks_at("/found/none").code(), "not_found");
    let lines = [
        "admin ana findThing a success",
        "admin ana findThing failed: not_found",
    ];
    assert_eq!(lab.trail.lines()[1..], lines);
    // What cannot be audited is not told, whether it is there or not.
    lab.trail.away.store(true, Ordering::SeqCst);
    for path in ["/found/a", "/found/none"] {
        assert_eq!(browser.looks_at(path).code(), "catalogue_unavailable");
    }
}

#[test]
fn what_the_client_may_not_do_is_refused_and_has_its_line() {
    let lab = Lab::start();
    let (mut admin, mut looks) = (lab.signed_in(&lab.admin), lab.signed_in(&lab.looks));
    assert_eq!(looks.posts("/things/a").code(), "not_allowed");
    assert_eq!(admin.posts("/kmip/operations/Ping").code(), "kmip_off");
    lab.reads_again(&Written {
        changes: false,
        ..WRITTEN
    });
    assert_eq!(admin.posts("/things/a").code(), "changes_off");
    assert_eq!(looks.posts("/things/a").code(), "not_allowed");
    assert_eq!(done(&lab), 0);
    let lines = [
        "looks ana changeThing failed: not_allowed",
        "admin ana askKmip failed: kmip_off",
        "admin ana changeThing failed: changes_off",
        "looks ana changeThing failed: not_allowed",
    ];
    assert_eq!(lab.trail.lines()[2..], lines);
    lab.trail.away.store(true, Ordering::SeqCst);
    assert_eq!(looks.posts("/things/a").code(), "catalogue_unavailable");
    lab.trail.away.store(false, Ordering::SeqCst);

    // What is of KMIP is not of who may change the server, and its lines are not of
    // the console.
    lab.reads_again(&Written {
        kmip: true,
        ..WRITTEN
    });
    assert_eq!(looks.session().json()["may"], json!(["look", "kmip"]));
    assert_eq!(
        admin.session().json()["may"],
        json!(["look", "change", "kmip"])
    );
    assert_eq!(looks.posts("/kmip/operations/Ping").status, 200);
    assert_eq!(done(&lab), 1);
    assert_eq!(lab.trail.lines()[2..], lines);
    // One that is refused before it gets to KMIP has the line of the call.
    let more = looks.posts("/kmip/operations/Ping?name=a");
    assert_eq!((more.code(), done(&lab)), ("bad_request".to_owned(), 1));
    assert_eq!(
        lab.trail.lines().last().unwrap(),
        "looks ana askKmip failed: bad_request"
    );
    lab.trail.away.store(true, Ordering::SeqCst);
    assert_eq!(
        looks.posts("/kmip/operations/Ping?name=a").code(),
        "catalogue_unavailable"
    );
}

#[test]
fn a_list_goes_on_where_it_ended_and_a_cursor_is_of_its_question() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    let first = browser.looks_at("/things").json();
    assert_eq!(first["items"].as_array().unwrap().len(), 50);
    let next = first["next"].as_str().unwrap();
    let second = browser.looks_at(&format!("/things?cursor={next}")).json();
    assert_eq!(second["items"][0], 50);
    let next_of_all = second["next"].as_str().unwrap();
    let last = browser
        .looks_at(&format!("/things?cursor={next_of_all}"))
        .json();
    assert_eq!(last["items"].as_array().unwrap().len(), 20);
    assert_eq!(last["next"], json!(null));
    // It is of the other parameters too, and of this server.
    let another = Lab::start();
    let first = if next.starts_with('0') { "1" } else { "0" };
    let changed = format!("{first}{}", &next[1..]);
    for query in [
        format!("cursor={next}&name=a"),
        format!("cursor={changed}"),
        format!("cursor={next}00"),
        format!("cursor={}", &next[..next.len() - 1]),
        "cursor=50".to_owned(),
        "cursor=%2B1".to_owned(),
    ] {
        let said = browser.looks_at(&format!("/things?{query}"));
        assert_eq!(said.code(), "bad_cursor", "{query}");
    }
    // A place in a list is that whatever is asked for from there.
    let three = browser.looks_at(&format!("/things?limit=3&cursor={next}"));
    assert_eq!(three.json()["items"], json!([50, 51, 52]));
    let mut elsewhere = another.signed_in(&another.admin);
    let said = elsewhere.looks_at(&format!("/things?cursor={next}"));
    assert_eq!(said.code(), "bad_cursor");
    for (limit, items) in [("1", 1), ("200", 120), ("007", 7)] {
        let said = browser.looks_at(&format!("/things?limit={limit}")).json();
        assert_eq!(said["items"].as_array().unwrap().len(), items);
    }
    let before = lab.trail.lines();
    for limit in ["0", "201", "-1", "%2B5", "x", "99999999999"] {
        let said = browser.looks_at(&format!("/things?limit={limit}"));
        assert_eq!(said.code(), "bad_request", "{limit}");
        assert_eq!(said.json()["errors"][0]["path"], "limit");
    }
    assert_eq!(lab.trail.lines(), before);
}

/// To read a table leaves no line, and to be refused one does; what is no list has its
/// line before it is answered, as ever.
#[test]
fn a_table_leaves_a_line_only_when_it_is_refused() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    let before = lab.trail.lines();
    for path in ["/table", "/table?name=a", "/table?refresh=true"] {
        assert_eq!(browser.looks_at(path).status, 200, "{path}");
    }
    assert_eq!(lab.trail.lines(), before);
    // By what the client may do, and by where it came from.
    let mut looks = lab.signed_in(&lab.looks);
    lab.reads_again(&Written {
        kmip: false,
        ..WRITTEN
    });
    assert_eq!(looks.looks_at("/table-of-kmip").code(), "kmip_off");
    let last = || lab.trail.lines().last().cloned().unwrap();
    assert_eq!(last(), "looks ana listTableOfKmip failed: kmip_off");
    let said = looks.asks("GET", "/api/v1/table?refresh=true", &LOOKS[..2], "");
    assert_eq!(said.unwrap().code(), "not_from_the_console");
    assert_eq!(last(), "looks - listTable failed: not_from_the_console");
    // Nor is that refusal told if its line cannot be written.
    lab.trail.away.store(true, Ordering::SeqCst);
    let said = looks.looks_at("/table-of-kmip");
    assert_eq!(said.code(), "catalogue_unavailable");
}

/// Nobody is there: a page that is left open signs out.
#[test]
fn what_is_brought_up_to_date_by_itself_does_not_prolong_the_session() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let mut idle = |path: &str, code: &str| {
        let said = browser.looks_at(path);
        let was = if said.status == 200 { "" } else { &said.code() };
        assert_eq!(was, code, "{path}");
        let session = browser.session().json();
        session["ends_in"]["idle_seconds"].as_u64().unwrap()
    };
    // However it is written, and whatever is wrong with it: two seconds less than 900.
    for (path, code) in [
        ("/table?refresh=true", ""),
        ("/table?name=a&refresh=true", ""),
        ("/table?%72efresh=true", ""),
        ("/table?refresh=false", "bad_request"),
        ("/table?refresh", "bad_request"),
        ("/table?refresh=true&refresh=true", "bad_request"),
        ("/table?refresh=true&other=1", "bad_request"),
    ] {
        assert!(idle(path, code) <= 897, "{path}");
    }
    // A call that has not that parameter does not take it, and is somebody.
    assert!(idle("/things?refresh=true", "bad_request") > 897);
    std::thread::sleep(std::time::Duration::from_millis(2100));
    assert!(idle("/table?refresh=true", "") <= 897);
    assert!(idle("/table?name=refresh", "") > 897);
}
