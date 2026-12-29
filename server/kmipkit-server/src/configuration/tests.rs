use std::process::Command;

use super::*;
use crate::lab::Lab;
use crate::settings::tests::{Files, HASH, with};

/// A file that is given as JSON, as the reader has it.
pub(crate) fn node(file: &Value) -> Node {
    with_secrets(file, "", 0, &[]).unwrap()
}

/// What stands in the answers in the place of what is at `place`.
fn hidden(place: &str) -> Value {
    json!({"secret": "set", "from": place})
}

/// The file `server.yaml` of a folder, and a server that started with it.
struct Server {
    files: Files,
    configuration: Configuration,
}

impl Server {
    fn new(test: &str, file: &Value) -> Server {
        let files = Files::new(test);
        files.write("server.yaml", &file.to_string(), 0o600);
        let path = files.folder.join("server.yaml");
        let configuration = Configuration::new(files.plugins, Some(&path), said(&files, file));
        Server {
            configuration: configuration.unwrap(),
            files,
        }
    }

    /// With every setting of a turn, as [`Files::whole`] has them.
    fn whole(test: &str, turn: usize) -> (Server, Value) {
        let files = Files::new(&format!("{test}-made"));
        let file = files.whole(turn);
        (Server::new(test, &file), file)
    }

    /// Somebody writes the file, and the server reads it again.
    fn reads(&self, file: &Value) -> Value {
        self.files.write("server.yaml", &file.to_string(), 0o600);
        self.configuration.reads_again();
        self.configuration.takes(said(&self.files, file));
        self.configuration.running(None)
    }

    fn version(&self) -> Value {
        self.configuration.running(None)["version"].clone()
    }

    fn validate(&self, configuration: &Value, may_open: bool) -> Value {
        let proposal = json!({"version": self.version(), "configuration": configuration});
        let said = self
            .configuration
            .validate(&proposal, may_open, &[])
            .unwrap();
        // It is done in the thread of a connection over TLS, which would fail for an
        // error of OpenSSL that was left there.
        assert!(openssl::error::ErrorStack::get().errors().is_empty());
        said
    }

    /// The place of the one error of a configuration, and why it is one.
    fn wrong(&self, configuration: &Value, may_open: bool) -> (String, String) {
        let said = self.validate(configuration, may_open);
        assert_eq!(said["valid"], false, "{said}");
        assert_eq!(said["errors"].as_array().unwrap().len(), 1, "{said}");
        let text = |name: &str| {
            said["errors"][0][name]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        };
        (text("path"), text("why"))
    }
}

fn said(files: &Files, file: &Value) -> Said {
    Said {
        text: file.to_string().into(),
        folder: files.folder.clone(),
    }
}

/// The page of the contract, `console/api/examples/v1/`.
fn example(name: &str) -> Value {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../console/api/examples/v1/"
    );
    serde_json::from_slice(&std::fs::read(format!("{folder}{name}")).unwrap()).unwrap()
}

/// Whether two have the same fields, each of the same kind; and the items of a
/// list, those of its first one. `null` is of any kind.
///
/// It does not prove that the answer fits the schema: it knows nothing of a field
/// that may be left out, of a format nor of a limit.
fn is_like(one: &Value, example: &Value, at: &str) {
    match (one, example) {
        (Value::Object(one), Value::Object(example)) => {
            let keys = |fields: &Map<String, Value>| fields.keys().cloned().collect::<Vec<_>>();
            assert_eq!(keys(one), keys(example), "{at}");
            for (key, value) in one {
                is_like(value, &example[key], &format!("{at}.{key}"));
            }
        }
        (Value::Array(one), Value::Array(example)) => {
            for item in one {
                is_like(item, example.first().expect(at), at);
            }
        }
        (Value::Null, _) | (_, Value::Null) => {}
        (one, example) => {
            let kind = |value: &Value| (value.is_string(), value.is_boolean(), value.is_number());
            assert_eq!(kind(one), kind(example), "{at}");
        }
    }
}

#[test]
fn every_setting_is_given_as_it_is_written_and_a_secret_is_not() {
    for turn in 0..4 {
        let (server, file) = Server::whole("given", turn);
        let mut given = with(
            &file,
            "clients[0].users[0].password_hash",
            Some(hidden("clients[0].users[0].password_hash")),
        );
        // Those of a process, and of a plugin that does not describe them.
        if turn == 0 || turn == 3 {
            given["plugin"]["settings"] = hidden("plugin.settings");
        }
        let said = server.configuration.running(None);
        assert_eq!(said["configuration"], given);
        assert_eq!(said["waits_for_a_restart"], json!([]));
    }
}

/// The page has the file in YAML, where 1.2 and "1.2" are the same text.
#[test]
fn the_example_of_the_page_is_the_example_of_the_contract() {
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/configuration.md");
    let page = std::fs::read_to_string(page).unwrap();
    let (_, page) = page.split_once("```yaml\n").unwrap();
    let (text, _) = page.split_once("```").unwrap();
    let (server, _) = Server::whole("page", 1);
    let said = Said {
        text: text.into(),
        folder: server.files.folder.clone(),
    };
    let configuration = Configuration::new(server.files.plugins, None, said).unwrap();
    let mut given = configuration.running(None)["configuration"].clone();
    let mut wanted = example("configuration.GET.json")["configuration"].clone();
    // The contract has the console, a client of it, and another state.
    wanted.as_object_mut().unwrap().remove("console");
    wanted["clients"].as_array_mut().unwrap().truncate(3);
    wanted["clients"][1]["process_with_keys"] = json!([]);
    given.as_object_mut().unwrap().remove("console");
    assert_eq!(given, wanted);
}

#[test]
fn the_answers_have_the_fields_of_the_contract() {
    let (server, file) = Server::whole("fields", 1);
    let more = with(&file, "limits.max_connections", Some(9.into()));
    server.reads(&more);
    let mut said = server
        .configuration
        .running(Some("clients[1].name: is missing"));
    let mut wanted = example("configuration.GET.json");
    // What is inside is what the file has, and another test looks at it.
    for one in [&mut said, &mut wanted] {
        one["configuration"] = json!({});
    }
    is_like(&said, &wanted, "configuration");
    let time = said["read_at"].as_str().unwrap();
    assert!(
        time.len() == 20 && time.ends_with('Z') && time.starts_with("20"),
        "{time}"
    );

    let denied = json!([{"certificate_sha256": "a5".repeat(32)}]);
    let subject = json!("clients/test-client-1.pem");
    let mut warned = file.clone();
    warned["denied_certificates"] = denied;
    let client = warned["clients"][0].as_object_mut().unwrap();
    client.remove("issuer_and_serial_number");
    client.insert("issuer_and_subject_of".to_owned(), subject);
    let valid = server.validate(&warned, true);
    let wrong = server.validate(&with(&file, "limits.max_depth", Some(0.into())), true);
    for (said, warnings) in [(valid, 1), (wrong, 0)] {
        is_like(
            &said,
            &example("configuration/validate.POST.json"),
            "validation",
        );
        assert_eq!(
            said["warnings"].as_array().unwrap().len(),
            warnings,
            "{said}"
        );
        assert_eq!(said["valid"], warnings == 1);
    }
}

/// A secret in every place that can have one: where it goes, and where somebody
/// put it by mistake or a plugin takes what nobody described.
#[test]
fn no_secret_is_in_an_answer() {
    let (_, file) = Server::whole("secrets-file", 1);
    let secret = |number: usize| format!("hunter-{number}");
    let places = [
        "clients[0].users[0].password_hash",
        "clients[0].users[0].password",
        "clients[0].unknown",
        "limits.max_connections",
        "limits.unknown",
        "listen.https.accept_other_forms",
        "listen.address",
        "catalogue.password",
        "catalogue.port",
        "plugin.settings.pin",
        "plugin.settings.seal_with",
        "plugin.settings.master_keys[0].key",
        "unknown",
        "random",
    ];
    let hide = |first: usize| {
        let mut file = file.clone();
        for (number, place) in places.iter().enumerate() {
            let mut value = json!(secret(first + number));
            // One that is deep, and one that is not a text.
            if *place == "listen.address" {
                value = json!({"deep": [value]});
            }
            file = with(&file, place, Some(value));
        }
        file
    };
    let is_nowhere = |said: &Value| {
        let text = said.to_string();
        for number in 0..2 * places.len() {
            assert!(!text.contains(&secret(number)), "{number}: {text}");
        }
        assert!(!text.contains("hunter"), "{text}");
    };
    let server = Server::new("secrets", &hide(0));
    let said = server.configuration.running(None);
    is_nowhere(&said);
    for place in places {
        assert!(
            said.to_string().contains(&hidden(place).to_string()),
            "{place}: {said}"
        );
    }
    // Each is another, and what waits for a restart says only where.
    let said = server.reads(&hide(places.len()));
    is_nowhere(&said);
    let waits = said["waits_for_a_restart"].as_array().unwrap();
    let mut waits: Vec<&str> = waits
        .iter()
        .map(|one| one["path"].as_str().unwrap())
        .collect();
    waits.sort_unstable();
    let mut wanted: Vec<&str> = places
        .into_iter()
        .filter(|at| !at.starts_with("cl"))
        .collect();
    // A list is one whole.
    wanted.retain(|at| !at.contains("master_keys"));
    wanted.push("plugin.settings.master_keys");
    wanted.sort_unstable();
    assert_eq!(waits, wanted);

    // The same of a plugin that nobody described, and of one that is a process.
    for turn in [0, 3] {
        let (server, file) = Server::whole("secrets-plugin", turn);
        let pins = json!({"pin": "hunter-1", "token": [{"pin": "hunter-2"}]});
        let said = server.reads(&with(&file, "plugin.settings", Some(pins)));
        is_nowhere(&said);
        let waits = json!([{"path": "plugin.settings", "value": hidden("plugin.settings")}]);
        assert_eq!(said["waits_for_a_restart"], waits);
        assert_eq!(
            said["configuration"]["plugin"]["settings"],
            hidden("plugin.settings")
        );
    }
}

/// With what waits in its place, what runs is what the file says: that is what a
/// change begins from.
#[test]
fn what_the_file_says_since_waits_for_a_restart_or_is_taken() {
    let (server, file) = Server::whole("waits", 1);
    let waiting = |changes: &[(&str, Option<Value>)], waits: Value| {
        let mut changed = file.clone();
        for (place, value) in changes {
            changed = with(&changed, place, value.clone());
        }
        let said = server.reads(&changed);
        assert_eq!(said["waits_for_a_restart"], waits, "{changes:?}");
        said["configuration"].clone()
    };
    let started = waiting(&[], json!([]));
    let hidden_client = started["clients"][0].clone();

    // A value, one more, one less; and what is not another.
    for (place, value) in [
        ("limits.max_connections", Some(json!(512))),
        ("catalogue.schema", None),
        (
            "listen.tls13_cipher_suites",
            Some(json!(["TLS_AES_256_GCM_SHA384"])),
        ),
        ("plugin.settings.master_keys[0].number", Some(json!(7))),
        ("metrics", None),
        ("listen.https", None),
        ("log_level", Some(json!("warn"))),
    ] {
        let mut wait = json!({"path": place.trim_end_matches("[0].number")});
        if let Some(value) = &value {
            wait["value"] = match place.ends_with(".number") {
                true => json!([{"number": 7, "file": "clients/test-ca.pem"}]),
                false => value.clone(),
            };
        }
        assert_eq!(
            waiting(&[(place, value)], json!([wait])),
            started,
            "{place}"
        );
    }
    // A block with nothing of its own is its settings, one by one.
    let limits = json!({"max_depth": 9});
    let running = waiting(
        &[
            ("signatures", None),
            ("journal", Some(json!({"look_for_seconds": 9}))),
        ],
        json!([
            {"path": "journal.interval_seconds"},
            {"path": "journal.look_for_seconds", "value": 9},
            {"path": "signatures.verify_sha1"},
        ]),
    );
    assert_eq!(running, started);
    // The clients are taken at once, and nothing waits.
    let another = json!([{"name": "another", "certificate_sha256": "b5".repeat(32)}]);
    let running = waiting(&[("clients", Some(another.clone()))], json!([]));
    assert_eq!(running["clients"], another);
    assert_eq!(
        waiting(&[("denied_certificates", None)], json!([])).get("denied_certificates"),
        None
    );
    assert_eq!(waiting(&[], json!([]))["clients"][0], hidden_client);

    // What was not there: the block that turns something on is one whole, and of
    // the one that does not each setting is.
    let mut less = file.clone();
    for block in ["metrics", "limits"] {
        less.as_object_mut().unwrap().remove(block);
    }
    let server = Server::new("waits-less", &less);
    let mut more = less.clone();
    more["metrics"] = file["metrics"].clone();
    more["limits"] = limits;
    let said = server.reads(&more);
    let waits = json!([
        {"path": "limits.max_depth", "value": 9},
        {"path": "metrics", "value": file["metrics"]},
    ]);
    assert_eq!(said["waits_for_a_restart"], waits);
    assert_eq!(said["configuration"].get("limits"), None);
    assert_eq!(said["configuration"].get("metrics"), None);
}

/// The console is opened by its block when the server starts, and what it may do
/// is read again.
#[test]
fn a_block_that_waits_may_have_what_is_read_again() {
    let (_, mut file) = Server::whole("console-file", 1);
    file["console"] = json!({"address": "127.0.0.1:0", "allow_changes": true, "max_sessions": 9});
    let server = Server::new("console", &file);
    let mut changed = file.clone();
    changed["console"] = json!({"address": "127.0.0.1:0", "kmip": true, "max_sessions": 8});
    let said = server.reads(&changed);
    let console = json!({"address": "127.0.0.1:0", "kmip": true, "max_sessions": 9});
    assert_eq!(said["configuration"]["console"], console);
    let waits = json!([{"path": "console.max_sessions", "value": 8}]);
    assert_eq!(said["waits_for_a_restart"], waits);
    // Without the block it is open until the restart, and changes nothing.
    changed.as_object_mut().unwrap().remove("console");
    let said = server.reads(&changed);
    let console = json!({"address": "127.0.0.1:0", "max_sessions": 9});
    assert_eq!(said["configuration"]["console"], console);
    assert_eq!(said["waits_for_a_restart"], json!([{"path": "console"}]));
}

#[test]
fn a_file_that_changes_is_seen_and_a_version_is_of_one_reading() {
    let (server, file) = Server::whole("changes", 1);
    let running = |failed: Option<&str>| server.configuration.running(failed);
    let first = running(None);
    let path = server
        .files
        .folder
        .join("server.yaml")
        .display()
        .to_string();
    assert_eq!(
        (&first["file"], &first["changed_since"]),
        (&json!(path), &json!(false))
    );
    assert_eq!(first["not_read_again"], Value::Null);

    // Somebody writes in it, and nobody has said so to the server.
    let longer = with(&file, "limits.max_depth", Some(9.into()));
    server
        .files
        .write("server.yaml", &longer.to_string(), 0o600);
    assert_eq!(running(None)["changed_since"], true);
    // It was told, and the file was refused: the server has seen it.
    server.configuration.reads_again();
    let failed = format!("{path}: clients[1].name: is missing");
    let said = running(Some(&failed));
    let why = json!({"path": "clients[1].name", "why": "is missing"});
    assert_eq!(
        (&said["not_read_again"], &said["changed_since"]),
        (&why, &json!(false))
    );
    assert_eq!(said["version"], first["version"]);
    assert_eq!(said["configuration"], first["configuration"]);
    // It is mended.
    server.files.write("server.yaml", &file.to_string(), 0o600);
    assert_eq!(running(Some(&failed))["changed_since"], true);
    let again = server.reads(&file);
    assert_eq!(again["changed_since"], false);
    // With the same text it is another reading. And another run is another.
    assert_ne!(again["version"], first["version"]);
    let (other, _) = Server::whole("changes-other", 1);
    assert_ne!(other.version(), first["version"]);
    std::fs::remove_file(server.files.folder.join("server.yaml")).unwrap();
    assert_eq!(running(None)["changed_since"], true);
}

#[test]
fn what_runs_is_valid_when_it_is_sent_back() {
    for turn in 0..4 {
        let (server, file) = Server::whole("back", turn);
        let running = server.configuration.running(None)["configuration"].clone();
        for may_open in [false, true] {
            let said = server.validate(&running, may_open);
            let valid = json!({"valid": true, "errors": [], "warnings": [], "not_checked": []});
            assert_eq!(said, valid, "{turn}");
        }
        // An item of a list may move, with its secret.
        let mut moved = running.clone();
        let first = json!({"name": "first", "certificate_sha256": "b5".repeat(32)});
        moved["clients"].as_array_mut().unwrap().insert(0, first);
        assert_eq!(server.validate(&moved, false)["valid"], true);
        // What is not a secret is what the file has.
        assert_eq!(running["clients"][0]["name"], file["clients"][0]["name"]);
    }
}

#[test]
fn a_secret_is_taken_only_where_it_came_from() {
    let (server, _) = Server::whole("moved", 0);
    let running = server.configuration.running(None)["configuration"].clone();
    let hash = "clients[0].users[0].password_hash";
    for (place, from) in [
        ("clients[0].name", hash),
        ("clients[0].users[0].name", hash),
        ("catalogue.host", "plugin.settings"),
        ("plugin.settings.pin", "plugin.settings"),
        (hash, "clients[1].users[0].password_hash"),
        (hash, "clients[0].name"),
        (hash, ""),
    ] {
        let mut moved = running.clone();
        if place.starts_with("plugin.settings.") {
            moved["plugin"]["settings"] = json!({});
        }
        let (at, why) = server.wrong(&with(&moved, place, Some(hidden(from))), true);
        assert_eq!(at, place, "{why}");
        assert!(why.starts_with("a secret is taken only"), "{why}");
    }
    // Those of a plugin are not given to another, nor to another process.
    for (place, value) in [
        ("plugin.name", json!("kmip")),
        ("plugin.process.user_id", json!(2)),
        ("plugin.process.socket", json!("/run/another/plugin.sock")),
    ] {
        let (at, why) = server.wrong(&with(&running, place, Some(value)), true);
        assert_eq!(at, "plugin.settings", "{why}");
    }
    // A new one is sent as it is.
    let new = with(&running, hash, Some(HASH.into()));
    assert_eq!(server.validate(&new, false)["valid"], true);
}

#[test]
fn an_error_is_what_the_command_says_with_its_place_apart() {
    let (server, file) = Server::whole("errors", 1);
    for (place, value, at) in [
        ("limits.max_depth", json!(129), "limits.max_depth"),
        ("clients[0].users[0].password_hash", json!("a password"), ""),
        (
            "clients[0].operations",
            json!(["Get"]),
            "clients[0].kmip_users.groups[0].operations",
        ),
        ("listen.key_file", json!("clients/test-ca.pem"), ""),
        ("a key: of nobody", json!(1), ""),
        ("limits.another", json!(1), ""),
        ("plugin.settings.seal_with", json!(2), "plugin.settings"),
        ("plugin.name", json!("nobody"), ""),
        ("catalogue.schema", json!("Bad Schema"), "catalogue"),
    ] {
        let wrong = with(&file, place, Some(value));
        let (path, why) = server.wrong(&wrong, true);
        assert_eq!(path, if at.is_empty() { place } else { at }, "{why}");
        server.files.write("wrong.yaml", &wrong.to_string(), 0o600);
        let wrong = server.files.folder.join("wrong.yaml");
        let said = config::load(&wrong, server.files.plugins).err().unwrap();
        assert_eq!(said, format!("{}: {path}: {why}", wrong.display()));
    }
    // What YAML cannot say, or the reader would take for something else.
    let null = with(&file, "catalogue.schema", Some(Value::Null));
    assert_eq!(server.wrong(&null, true).0, "catalogue.schema");
    let deep = (0..12).fold(json!(1), |inside, _| json!([inside]));
    let (_, why) = server.wrong(&with(&file, "limits", Some(deep)), true);
    assert_eq!(why, "nested too deep");
}

#[test]
fn a_proposal_is_of_the_last_reading_and_has_nothing_else() {
    let (server, file) = Server::whole("proposal", 1);
    let validate = |proposal: Value| server.configuration.validate(&proposal, true, &[]).err();
    let old = server.version();
    server.reads(&file);
    let of = |version: &Value| json!({"version": version, "configuration": file});
    assert_eq!(validate(of(&old)), Some(Refusal::ConfigurationChanged));
    assert_eq!(validate(of(&server.version())), None);
    let places = |proposal: Value| match validate(proposal) {
        Some(Refusal::BadRequest(errors)) => errors
            .iter()
            .map(|one| one["path"].clone())
            .collect::<Value>(),
        other => panic!("{other:?}"),
    };
    let mut more = of(&server.version());
    more["apply"] = true.into();
    assert_eq!(places(more), json!(["apply"]));
    assert_eq!(
        places(json!({"version": 1})),
        json!(["version", "configuration"])
    );
    assert_eq!(places(json!([])), json!([null]));
}

#[test]
fn one_proposal_is_looked_at_at_a_time() {
    let (server, file) = Server::whole("busy", 1);
    let proposal = json!({"version": server.version(), "configuration": file});
    let one = server.configuration.checking.lock().unwrap();
    let said = server.configuration.validate(&proposal, false, &[]);
    assert_eq!(said, Err(Refusal::Busy));
    drop(one);
    assert_eq!(server.validate(&file, false)["valid"], true);
}

/// Of each file that the server opens to say if a configuration is valid, and of
/// each name that it looks up: who may only look is told that it was not looked at,
/// and nothing of what is there.
#[test]
fn who_may_only_look_opens_nothing_new() {
    let mut looked = HashSet::new();
    let files = Files::new("look-made");
    // No resolver is asked for a name this long.
    let name = format!("{}.invalid:1", "x".repeat(70));
    files.each(|setting, place, file| {
        let new = match setting.kind() {
            "file" if setting.is_opened() && !place.starts_with("plugin.settings.") => "/no/file",
            "address" if setting.is("names") => name.as_str(),
            _ => return,
        };
        let server = Server::new("look", file);
        let proposal = with(file, place, Some(new.into()));
        let said = server.validate(&proposal, false);
        assert_eq!(said["valid"], true, "{place}: {said}");
        let mut not_checked = said["not_checked"].as_array().unwrap().clone();
        assert_eq!(
            not_checked[0],
            json!(place.trim_end_matches(".issuer_file")),
            "{said}"
        );
        not_checked.remove(0);
        // With other authorities, nobody knows if one of them signed a certificate.
        let of_a_certificate = |one: &Value| one.as_str().unwrap().contains(".issuer_and_");
        assert!(not_checked.iter().all(of_a_certificate), "{said}");
        assert_eq!(
            not_checked.is_empty(),
            place != "listen.client_ca_file" || {
                let text = file.to_string();
                !text.contains("issuer_and_")
            }
        );
        // And who may change it is told.
        let (at, why) = server.wrong(&proposal, true);
        assert!(place.starts_with(&at), "{place}: {at}: {why}");
        looked.insert(setting.id().to_owned());
    });
    assert!(looked.len() >= 11, "{looked:?}");
}

#[test]
fn what_is_not_checked_does_not_hide_the_rest() {
    let (server, file) = Server::whole("rest", 3);
    let mut proposal = file.clone();
    let clients = proposal["clients"].as_array_mut().unwrap();
    clients.push(json!({"name": "new", "issuer_and_subject_of": "/no/file", "operations": ["No"]}));
    let said = server.validate(&proposal, false);
    let error = "not an operation of KMIP, written as in JSON and XML: DiscoverVersions";
    assert_eq!(
        said["errors"],
        json!([{"path": "clients[1].operations", "why": error}])
    );
    assert_eq!(
        said["not_checked"],
        json!(["clients[1].issuer_and_subject_of"])
    );

    // Two ways of saying which certificate it is are an error, and open nothing.
    let serial = json!({"issuer_file": "/no/file", "serial_number": "1"});
    let ways = [
        ("certificate_sha256", json!("b5".repeat(32))),
        ("issuer_and_serial_number", serial.clone()),
        ("issuer_and_subject_of", json!("/no/file")),
    ];
    for left_out in 0..=ways.len() {
        let mut client = json!({"name": "new"});
        for (number, (key, value)) in ways.iter().enumerate() {
            if number != left_out {
                client[*key] = value.clone();
            }
        }
        proposal["clients"][1] = client;
        let (at, why) = server.wrong(&proposal, false);
        assert!(at.starts_with("clients[1]."), "{at}: {why}");
        assert!(!why.contains("os error"), "{why}");
    }

    // A certificate that is denied, and whose file was not opened, is not one that
    // is denied by its fingerprint.
    let mut proposal = file.clone();
    let client = proposal["clients"][0].as_object_mut().unwrap();
    client.remove("certificate_sha256");
    client.insert(
        "issuer_and_subject_of".to_owned(),
        json!("clients/test-ca.pem"),
    );
    let server = Server::new("rest-denied", &proposal);
    proposal["denied_certificates"] = json!([{"issuer_and_serial_number": serial}]);
    let said = server.validate(&proposal, false);
    assert_eq!(
        (&said["valid"], &said["warnings"]),
        (&json!(true), &json!([])),
        "{said}"
    );
    let denied = json!({"certificate_sha256": "b5".repeat(32)});
    proposal["denied_certificates"]
        .as_array_mut()
        .unwrap()
        .push(denied);
    let said = server.validate(&proposal, false);
    assert_eq!(said["warnings"][0]["why"], config::CAN_BE_REWRITTEN);
}

/// The file of a secret of a plugin that is compiled in, which the server looks at
/// and the plugin opens.
#[test]
fn a_secret_file_of_a_plugin_is_looked_at_as_the_others() {
    let (server, file) = Server::whole("pin", 3);
    let with_pin = |name: &str| with(&file, "plugin.settings", Some(json!({"pin_file": name})));
    let said = server.validate(&with_pin("/no/pin"), false);
    assert_eq!(said["valid"], true, "{said}");
    assert_eq!(said["not_checked"], json!(["plugin.settings.pin_file"]));
    let (at, why) = server.wrong(&with_pin("/no/pin"), true);
    assert_eq!(at, "plugin.settings", "{why}");
    // Once it is of the server, it is looked at.
    server.files.write("pin", "1234\n", 0o600);
    server.reads(&with_pin("pin"));
    server.files.write("pin", "1234\n", 0o644);
    assert_eq!(server.wrong(&with_pin("pin"), false).0, "plugin.settings");
}

/// What has no end, or gives nothing until somebody writes in it, is not opened.
#[test]
fn only_a_file_of_a_size_is_opened() {
    let (server, file) = Server::whole("sizes", 1);
    let path = |name: &str| server.files.folder.join(name).display().to_string();
    let pipe = path("pipe");
    assert!(
        Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    server.files.write("empty", "", 0o600);
    server
        .files
        .write("large", &"x".repeat(LARGEST as usize + 1), 0o600);
    server
        .files
        .write("largest", &"x".repeat(LARGEST as usize), 0o600);
    let refused = [
        "/dev/zero",
        "/dev/stdin",
        "/proc/self/environ",
        "/",
        &pipe,
        "empty",
        "large",
    ];
    for setting in [
        "listen.client_ca_file",
        "clients[0].issuer_and_serial_number.issuer_file",
    ] {
        let mut file = file.clone();
        let client = file["clients"][0].as_object_mut().unwrap();
        client.remove("issuer_and_subject_of");
        let serial = json!({"issuer_file": "clients/test-ca.pem", "serial_number": "1"});
        client.insert("issuer_and_serial_number".to_owned(), serial);
        for name in refused {
            let (at, why) = server.wrong(&with(&file, setting, Some(name.into())), true);
            assert_eq!(at, setting, "{name}: {why}");
            assert!(
                why.starts_with("it must be a file, not empty"),
                "{name}: {why}"
            );
        }
        let (_, why) = server.wrong(&with(&file, setting, Some("largest".into())), true);
        assert!(!why.starts_with("it must be a file"), "{why}");
    }
}

#[test]
fn a_lab_has_no_file_and_is_valid_as_it_is() {
    let files = Files::new("lab");
    let lab = Lab::make(&files.folder).unwrap();
    let text = "catalogue: {host: h, database: d, user: u, password_file: password}\n";
    files.write("lab.yaml", text, 0o600);
    let config = config::load_lab(&files.folder.join("lab.yaml"), &lab, files.plugins).unwrap();
    let configuration = Configuration::new(files.plugins, None, config.said).unwrap();
    let running = configuration.running(None);
    assert_eq!(
        (&running["file"], &running["changed_since"]),
        (&Value::Null, &json!(false))
    );
    assert!(!running.to_string().contains("pbkdf2"), "{running}");
    assert_eq!(running["configuration"]["catalogue"]["host"], "h");
    let proposal = json!({
        "version": running["version"], "configuration": running["configuration"],
    });
    let said = configuration.validate(&proposal, false, &[]).unwrap();
    assert_eq!(
        (&said["valid"], &said["not_checked"]),
        (&json!(true), &json!([])),
        "{said}"
    );
}

#[test]
fn a_time_is_written_as_the_contract_says() {
    let at = |seconds| SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(seconds);
    assert_eq!(rfc3339(at(1_798_393_233_999)), "2026-12-27T17:40:33Z");
    assert_eq!(
        rfc3339_exact(at(1_798_393_233_009)),
        "2026-12-27T17:40:33.009000Z"
    );
    assert_eq!(
        rfc3339_exact(at(1_798_393_233_000)),
        "2026-12-27T17:40:33.000000Z"
    );
}
