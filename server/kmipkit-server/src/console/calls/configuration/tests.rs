//! The configuration as the page is told it: by a server that has a file, in a
//! folder with all that it names.

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use kmipkit_server_core::core::tenants::add_tenant;
use openssl::base64::encode_block;
use serde_json::{Value, json};

use super::super::testing::{Lab, fits};
use super::super::*;
use crate::config::Said as Read;
use crate::configuration::Refusal;
use crate::console::tests::{self as console, Browser, CHANGES, LOOKS, Said};
use crate::settings;
use crate::settings::tests::{Files, HASH, with};

/// A lab whose server started with the file that `make` gives. `largest`: of a
/// request.
fn started(test: &str, largest: usize, make: impl FnOnce(&Files) -> Value) -> (Lab, Files) {
    let files = Files::new(&format!("calls-{test}"));
    let file = make(&files);
    files.write("server.yaml", &file.to_string(), 0o600);
    let path = files.folder.join("server.yaml");
    let configuration = Configuration::new(files.plugins, Some(&path), read(&files, &file));
    let mut lab = Lab::new();
    let server = Arc::new(Server {
        core: Arc::clone(&lab.server.core),
        store: Arc::clone(&lab.server.store),
        configuration: Arc::new(configuration.unwrap()),
        reload: Arc::default(),
        trail: Arc::clone(&lab.server.trail),
        metrics: Arc::clone(&lab.server.metrics),
        plugin: lab.server.plugin.clone(),
        what: lab.server.what.clone(),
        node: lab.server.node.clone(),
        under_way: Arc::default(),
        overview: Arc::clone(&lab.server.overview),
        verification: Arc::default(),
    });
    let limits = |limits: &mut kmipkit_server_core::door::Limits| {
        limits.max_request_bytes = largest;
    };
    let core = Box::new(Arc::clone(&server.core));
    lab.console = console::Lab::on(&[], limits, |_| {}, core, (TABLE, Arc::clone(&server)));
    lab.server = server;
    (lab, files)
}

const MIB: usize = 1 << 20;

fn read(files: &Files, file: &Value) -> Read {
    Read {
        text: file.to_string().into(),
        folder: files.folder.clone(),
    }
}

/// Somebody writes the file and it is read again, by what reads it when the server is
/// told to. It has to be refused.
fn is_refused(lab: &Lab, files: &Files, file: &Value) {
    files.write("server.yaml", &file.to_string(), 0o600);
    let (path, server) = (files.folder.join("server.yaml"), &lab.server);
    let (asked, stop) = (AtomicBool::new(true), AtomicBool::new(false));
    std::thread::scope(|scope| {
        let with = (&*path, files.plugins, Vec::new());
        let of = (&*server.core, &*lab.console.door);
        let configuration = &server.configuration;
        let flags = (&asked, &stop);
        scope.spawn(move || server.reload.run(with, configuration, of, flags));
        let began = Instant::now();
        // The flag is taken before the file is read, and `run` ends after it.
        while asked.load(Ordering::SeqCst) && began.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(5));
        }
        stop.store(true, Ordering::SeqCst);
    });
    assert!(server.reload.failed().is_some(), "it was taken: {file}");
}

/// What a browser is answered, which fits the contract.
fn asks(browser: &mut Browser, method: &str, path: &str, body: &str) -> Said {
    let headers = match method {
        "GET" => &LOOKS[..],
        _ => &CHANGES,
    };
    let said = browser.asks(method, &format!("/api/v1{path}"), headers, body);
    let said = said.expect("an answer");
    fits(method, path, said.status, &said.json());
    said
}

fn configuration(browser: &mut Browser) -> Value {
    let said = asks(browser, "GET", "/configuration", "");
    assert_eq!(said.status, 200);
    said.json()
}

fn validates(browser: &mut Browser, version: &Value, configuration: &Value) -> Value {
    let proposal = json!({ "version": version, "configuration": configuration });
    let path = "/configuration/validate";
    let said = asks(browser, "POST", path, &proposal.to_string());
    assert_eq!(said.status, 200, "{}", said.json());
    said.json()
}

/// How many lines the audit trail has of a call.
fn lines(lab: &Lab, call: &str) -> i64 {
    let count = "SELECT count(*) FROM audit WHERE operation = $1 AND outcome = 'success'";
    let operation = format!("console: {call}");
    let row = lab
        .catalogue
        .look(|client| client.query_one(count, &[&operation]));
    row.unwrap().get(0)
}

/// Every file of the folder: what it has, and when it was written.
fn folder(files: &Files) -> BTreeMap<String, (Vec<u8>, SystemTime)> {
    let mut all = BTreeMap::new();
    let mut folders = vec![files.folder.clone()];
    while let Some(folder) = folders.pop() {
        for file in std::fs::read_dir(folder).unwrap() {
            let (path, about) = file.map(|f| (f.path(), f.metadata().unwrap())).unwrap();
            if about.is_dir() {
                folders.push(path);
            } else if about.is_file() {
                let has = (std::fs::read(&path).unwrap(), about.modified().unwrap());
                all.insert(path.display().to_string(), has);
            }
        }
    }
    all
}

#[test]
fn what_waits_for_a_restart_and_what_was_refused_are_told() {
    let (lab, files) = started("tells", MIB, |files| files.whole(1));
    let file = files.whole(1);
    let first = lab.looks("/configuration");
    assert_eq!(first["file"], json!(files.folder.join("server.yaml")));
    assert_eq!(first["waits_for_a_restart"], json!([]));
    assert_eq!(first["not_read_again"], Value::Null);

    let more = with(&file, "limits.max_connections", Some(512.into()));
    files.write("server.yaml", &more.to_string(), 0o600);
    assert_eq!(lab.looks("/configuration")["changed_since"], true);
    lab.server.configuration.reads_again();
    lab.server.configuration.takes(read(&files, &more));
    is_refused(&lab, &files, &with(&more, "clients[0].name", None));
    let said = lab.looks("/configuration");
    let waits = json!([{ "path": "limits.max_connections", "value": 512 }]);
    assert_eq!(said["waits_for_a_restart"], waits);
    let why = json!({ "path": "clients[0].name", "why": "is missing" });
    assert_eq!(said["not_read_again"], why);
    assert_eq!(said["changed_since"], false);
    assert_eq!(said["configuration"], first["configuration"]);
    assert_ne!(said["version"], first["version"]);
}

#[test]
fn the_description_is_told_with_the_catalogue_away_and_the_rest_is_not() {
    let (lab, files) = started("away", MIB, |files| files.whole(1));
    let described = lab.looks("/configuration/description");
    assert_eq!(described, settings::describe(files.plugins));
    let mut browser = lab.console.signed_in(&lab.console.looks);
    let running = configuration(&mut browser);
    validates(&mut browser, &running["version"], &running["configuration"]);
    let calls = [
        "describeConfiguration",
        "getConfiguration",
        "validateConfiguration",
    ];
    assert_eq!(calls.map(|call| lines(&lab, call)), [0, 1, 1]);

    lab.store.away(true);
    let said = asks(&mut browser, "GET", "/configuration/description", "");
    assert_eq!((said.status, said.json()), (200, described));
    let proposal = json!({ "version": running["version"], "configuration": {} }).to_string();
    for (method, path, body) in [
        ("GET", "/configuration", ""),
        ("POST", "/configuration/validate", &proposal),
    ] {
        let said = asks(&mut browser, method, path, body);
        assert_eq!(said.code(), "catalogue_unavailable");
    }
}

#[test]
fn what_is_no_proposal_is_refused() {
    let (lab, _files) = started("refused", 4096, |files| files.whole(1));
    let version = &lab.looks("/configuration")["version"];
    let validate = |body: &str| lab.asks_with("POST", "/configuration/validate", body);
    for (body, paths) in [
        ("{", json!([null])),
        ("\"hunter\"", json!([null])),
        ("{}", json!(["version", "configuration"])),
        (
            r#"{"version": 1, "configuration": "hunter"}"#,
            json!(["version", "configuration"]),
        ),
        (
            r#"{"version": "hunter", "configuration": {}, "apply": true}"#,
            json!(["apply"]),
        ),
    ] {
        let said = validate(body);
        assert_eq!(said.code(), "bad_request", "{body}");
        let said = said.json();
        assert!(!said.to_string().contains("hunter"), "{said}");
        let errors = said["errors"].as_array().unwrap().iter();
        let places: Value = errors.map(|one| one["path"].clone()).collect();
        assert_eq!(places, paths, "{body}");
    }
    let other = json!({ "version": "r1-0", "configuration": {} }).to_string();
    assert_eq!(validate(&other).code(), "configuration_changed");
    // As deep as JSON is read, and as large as the server takes.
    let deep = format!("{}1{}", "[".repeat(100), "]".repeat(100));
    let deep = format!(r#"{{"version": {version}, "configuration": {{"limits": {deep}}}}}"#);
    let why = json!([{ "path": "limits", "why": "nested too deep" }]);
    let said = validate(&deep).json();
    assert!(said["errors"][0]["path"].is_string(), "{said}");
    assert_eq!(said["errors"][0]["why"], why[0]["why"]);
    assert_eq!(validate(&"x".repeat(4097)).code(), "too_large");
    let busy = super::refused(Refusal::Busy);
    assert_eq!((busy.status, busy.code), (409, "busy"));
}

/// Somebody who may only look cannot tell a file that is there from one that is not,
/// nor what is in it, by any setting whose file the server opens; nor by a name that
/// it looks up. A pipe would keep the answer waiting if it were opened.
#[test]
fn who_may_only_look_does_not_learn_what_the_machine_has() {
    for turn in 0..4 {
        let (lab, files) = started(&format!("look-{turn}"), MIB, |files| files.whole(turn));
        files.write("open", "for everybody\n", 0o644);
        files.write("empty", "", 0o600);
        files.write("pin", "1234\n", 0o600);
        let pipe = files.folder.join("pipe");
        let made = Command::new("mkfifo").arg(&pipe).status().unwrap();
        assert!(made.success());
        let names = [
            "/no/file",
            "open",
            "empty",
            "pin",
            "pipe",
            "clients",
            "/dev/zero",
            "/etc/shadow",
            "server.yaml",
            // Of the server, in other settings.
            "password",
            "audit.key",
            "test-server.key",
            "test-server.pem",
            "clients/test-ca.pem",
            "clients/test-client-1.pem",
        ];
        let addresses = ["localhost:1", "no-such-name.invalid:1"];
        let mut browser = lab.console.signed_in(&lab.console.looks);
        let version = configuration(&mut browser)["version"].clone();
        let file = files.whole(turn);
        let mut places = Vec::new();
        files.each(|setting, place, of| {
            let tried = match setting.kind() {
                "file" if setting.is_opened() => &names[..],
                "address" if setting.is("names") => &addresses,
                _ => return,
            };
            if *of == file {
                places.push((place.to_owned(), tried.to_vec()));
            }
        });
        if turn == 3 {
            // Of a plugin that does not describe its settings.
            places.push(("plugin.settings.pin_file".to_owned(), names.to_vec()));
        }
        assert!(places.len() >= 5, "{places:?}");
        for (place, tried) in places {
            // What a plugin opens later is not opened to say this.
            let is_of_the_plugin = place.starts_with("plugin.settings.");
            let written = place.replace(['.', '['], "/").replace(']', "");
            let written = file.pointer(&format!("/{written}"));
            let written = written.and_then(Value::as_str).unwrap_or_default();
            let mut said = Vec::new();
            for name in tried.into_iter().filter(|name| *name != written) {
                let proposal = with(&file, &place, Some(name.into()));
                said.push((name, validates(&mut browser, &version, &proposal)));
            }
            let (_, first) = &said[0];
            assert_eq!(first["valid"], true, "{place}: {first}");
            let is_said = first["not_checked"].as_array().unwrap().iter().any(|one| {
                let one = one.as_str().unwrap();
                place.starts_with(one)
            });
            assert!(is_said || is_of_the_plugin, "{place}: {first}");
            for (name, other) in &said {
                assert_eq!(other, first, "{place}: {name}");
            }
        }
    }
}

/// Who may change the configuration is told of each file, if the server lets its
/// console change things. If it does not, nobody is.
#[test]
fn who_may_change_is_told_while_changes_are_on() {
    let (lab, files) = started("change", MIB, |files| files.whole(1));
    let version = lab.looks("/configuration")["version"].clone();
    let place = "listen.client_ca_file";
    let of = |name: &str| with(&files.whole(1), place, Some(name.into()));
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let mut why = |name: &str| {
        let said = validates(&mut browser, &version, &of(name));
        assert_eq!(said["not_checked"], json!([]), "{name}");
        assert_eq!(said["errors"][0]["path"], place, "{name}: {said}");
        said["errors"][0]["why"].as_str().unwrap().to_owned()
    };
    assert!(why("/no/file").contains("No such file"));
    assert!(why("/dev/zero").starts_with("it must be a file, not empty"));
    assert!(why("password").contains("cannot be read as PEM"));

    lab.console.reads_again(&console::Written {
        changes: false,
        ..console::WRITTEN
    });
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let said = validates(&mut browser, &version, &of("/no/file"));
    assert_eq!(said["valid"], true, "{said}");
    assert_eq!(said["not_checked"][0], place);
}

/// The file would be refused when it is read, and so it is said here.
#[test]
fn a_client_of_a_tenant_that_nobody_added_is_not_valid() {
    let (lab, files) = started("tenants", MIB, |files| files.whole(1));
    let version = lab.looks("/configuration")["version"].clone();
    let file = with(&files.whole(1), "clients[0].console", None);
    let of = with(&file, "clients[0].tenant", Some("acme".into()));
    let mut browser = lab.console.signed_in(&lab.console.looks);
    let said = validates(&mut browser, &version, &of);
    assert_eq!(said["errors"][0]["path"], "clients", "{said}");
    add_tenant(&*lab.store, "acme").unwrap();
    let said = validates(&mut browser, &version, &of);
    assert_eq!(
        (&said["valid"], &said["errors"]),
        (&json!(true), &json!([]))
    );
    let warnings = said["warnings"].as_array().unwrap().len();
    // One that was removed does not stop a server that starts again.
    let mut transaction = lab.store.begin().unwrap();
    transaction.close_tenant("acme").unwrap();
    transaction.commit().unwrap();
    let said = validates(&mut browser, &version, &of);
    assert_eq!(said["valid"], true);
    let said = said["warnings"].as_array().unwrap();
    assert_eq!(said.len(), warnings + 1, "{said:?}");
}

#[test]
fn nothing_is_changed_by_asking() {
    let (lab, files) = started("nothing", MIB, |files| files.whole(1));
    let (file, before) = (files.whole(1), folder(&files));
    let level = log::max_level();
    let first = lab.looks("/configuration");
    let another = json!([{ "name": "another", "certificate_sha256": "b5".repeat(32) }]);
    let mut other = with(&file, "clients", Some(another));
    // An authority names its clients.
    other = with(&other, "authorities", None);
    for (place, value) in [
        ("status_socket", json!("new.sock")),
        ("audit.send_to", json!("new.jsonl")),
        ("log_level", json!("off")),
        ("limits.max_connections", json!(1)),
    ] {
        other = with(&other, place, Some(value));
    }
    let wrong = with(&other, "limits.max_depth", Some(0.into()));
    for who in [&lab.console.looks, &lab.console.admin] {
        let mut browser = lab.console.signed_in(who);
        for (proposal, valid) in [(&other, true), (&wrong, false)] {
            let said = validates(&mut browser, &first["version"], proposal);
            assert_eq!(said["valid"], valid, "{said}");
        }
        assert_eq!(configuration(&mut browser), first);
    }
    assert_eq!(log::max_level(), level);
    assert!(folder(&files) == before, "something was written");
    assert_eq!(lab.server.reload.failed(), None);
}

/// A text as it is, in hexadecimal and in base64.
fn forms(secret: &str) -> [String; 4] {
    let hex: String = secret.bytes().map(|byte| format!("{byte:02x}")).collect();
    let base64 = encode_block(secret.as_bytes());
    let base64 = base64.trim_end_matches('=').to_owned();
    [secret.to_owned(), hex.to_uppercase(), hex, base64]
}

/// In no answer, to nobody: what is in a setting that is a secret or that nobody
/// described, and what is in any file that the configuration names, also when it is
/// proposed where it is not what is expected.
#[test]
fn no_secret_leaves() {
    const PIN: &str = "hunter-4711-of-a-token";
    for turn in 0..4 {
        let (lab, files) = started(&format!("secrets-{turn}"), MIB, |files| {
            files.write("password", "the-password-of-the-catalogue\n", 0o600);
            files.write("pin", "the-pin-in-a-file\n", 0o600);
            let file = files.whole(turn);
            match turn {
                0 => with(&file, "plugin.settings", Some(json!({ "pin": PIN }))),
                3 => with(
                    &file,
                    "plugin.settings",
                    Some(json!({ "pin": PIN, "pin_file": "pin" })),
                ),
                _ => with(&file, "unknown", Some(PIN.into())),
            }
        });
        let mut secrets = vec![PIN.to_owned(), HASH.to_owned()];
        secrets.extend(HASH.rsplit('$').take(2).map(str::to_owned));
        let has = folder(&files);
        for (name, (content, _)) in &has {
            let text = String::from_utf8_lossy(content);
            // The configuration is told but for its secrets, which are there above.
            let lines = text.lines().filter(|_| !name.ends_with("server.yaml"));
            let lines = lines.filter(|line| line.len() >= 4 && !line.starts_with("-----"));
            secrets.extend(lines.map(str::to_owned));
        }
        assert!(secrets.len() > 50, "{}", secrets.len());
        let forms: Vec<_> = secrets.iter().flat_map(|secret| forms(secret)).collect();
        let is_nowhere = |said: &Value, what: &str| {
            let text = said.to_string();
            let found = forms.iter().find(|form| text.contains(form.as_str()));
            assert_eq!(found, None, "{what}: {text}");
        };

        let mut seen = 0;
        for who in [&lab.console.looks, &lab.console.admin] {
            let mut browser = lab.console.signed_in(who);
            let running = configuration(&mut browser);
            is_nowhere(&running, "the configuration");
            let hidden = json!({ "secret": "set", "from": "clients[0].users[0].password_hash" });
            let user = &running["configuration"]["clients"][0]["users"][0];
            assert_eq!(user["password_hash"], hidden);
            let described = asks(&mut browser, "GET", "/configuration/description", "");
            is_nowhere(&described.json(), "the description");
            let version = &running["version"];
            let mut validated = |proposal: &Value, what: &str| {
                is_nowhere(&validates(&mut browser, version, proposal), what);
                seen += 1;
            };
            let mut good = running["configuration"].clone();
            good.as_object_mut().unwrap().remove("unknown");
            validated(&running["configuration"], "what runs");
            // A secret, sent back where it would be seen.
            for (place, from) in [
                ("clients[0].name", "clients[0].users[0].password_hash"),
                ("catalogue.host", "plugin.settings"),
                ("log_level", "unknown"),
            ] {
                let secret = json!({ "secret": "set", "from": from });
                validated(&with(&good, place, Some(secret)), place);
            }
            // Each file in the place of each other.
            files.each(|setting, place, of| {
                let is_here = *of == files.whole(turn);
                if !is_here || setting.kind() != "file" || place.starts_with("plugin.settings.") {
                    return;
                }
                for name in has.keys() {
                    validated(&with(&good, place, Some(name.as_str().into())), place);
                }
            });
            if turn == 3 {
                for name in has.keys() {
                    let settings = json!({ "pin_file": name });
                    validated(&with(&good, "plugin.settings", Some(settings)), "a pin");
                }
            }
        }
        assert!(seen > 100, "{seen}");

        // And why a file was refused does not say what it has.
        let file = files.whole(turn);
        for (place, value) in [
            ("clients[0].users[0].password_hash", json!(PIN)),
            ("limits.max_depth", json!(PIN)),
            ("log_level", json!(PIN)),
            ("catalogue.password", json!(PIN)),
            ("audit.key_file", json!("password")),
            ("listen.key_file", json!("password")),
            ("plugin.name", json!({ "pin": PIN })),
        ] {
            is_refused(&lab, &files, &with(&file, place, Some(value)));
            let said = lab.looks("/configuration");
            assert!(said["not_read_again"]["why"].is_string(), "{said}");
            is_nowhere(&said, place);
        }
    }
}
