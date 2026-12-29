//! A server that runs, for the tests of the calls: a core on a catalogue of its own
//! with a fake backend, behind the door of the console over TLS. And the contract, which
//! every answer is compared with.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use kmipkit_plugin::{Config, Plugin as _};
use kmipkit_plugin_fake::FakePlugin;
use kmipkit_server_core::core;
use kmipkit_server_core::gate::Gate;
use kmipkit_server_core::store::FailingStore;
use kmipkit_server_postgres::testing::TestCatalogue;
use serde_json::{Value, json};

use super::*;
use crate::config::{self, Node};
use crate::console::tests::{self as console, CHANGES, LOOKS, PRODUCT, Said};
use crate::settings::tests::Files;

/// Its fields end in this order: the door before what it is in front of.
pub struct Lab {
    pub console: console::Lab,
    pub server: Arc<Server>,
    /// The store of the server, which can go away.
    pub store: Arc<FailingStore>,
    /// The backend, which can go away.
    pub plugin: FakePlugin,
    pub catalogue: TestCatalogue,
}

impl Lab {
    pub fn new() -> Lab {
        Lab::with(core::Settings::default())
    }

    pub fn with(settings: core::Settings) -> Lab {
        let (catalogue, plugin) = (TestCatalogue::new(), FakePlugin::new());
        let opened = catalogue.open("fake").unwrap();
        let node = (opened.node(), SystemTime::now());
        let store = Arc::new(FailingStore::new(Box::new(opened)));
        let backend = plugin.open(&Config::new("{}")).unwrap();
        let of_the_core = Box::new(Arc::clone(&store));
        let core = Arc::new(Core::new(of_the_core, Gate::new(backend), settings));
        let files = Files::new(&catalogue.config().schema);
        let file = files.read(&files.whole(0)).unwrap();
        let overview = overview::Overview::new(&file);
        let configuration = Configuration::new(files.plugins, None, file.said).unwrap();
        let info = plugin.info();
        let named = [info.name.clone(), info.version.clone()];
        let server = Arc::new(Server {
            store: store.clone(),
            trail: Arc::new(Trail::new(store.clone(), None)),
            configuration: Arc::new(configuration),
            reload: Arc::default(),
            metrics: Arc::new(Metrics::new(Arc::clone(&core), named, false)),
            plugin: (info, None),
            what: OnceLock::new(),
            under_way: Arc::default(),
            overview: Arc::new(overview),
            verification: Arc::default(),
            core: Arc::clone(&core),
            node,
        });
        let calls = (TABLE, Arc::clone(&server));
        let console = console::Lab::on(&[], |_| {}, |_| {}, Box::new(core), calls);
        server
            .metrics
            .console
            .get_or_init(|| Arc::clone(&console.requests));
        let listens = ["127.0.0.1:5696", "127.0.0.1:9443"].map(|at| Some(at.parse().unwrap()));
        let listens = [listens[0], None, listens[1], None];
        let program = (&PRODUCT, &["a notice"][..], false);
        let what = server::described(&server, program, &file.door, listens);
        server.what.get_or_init(|| what);
        Lab {
            console,
            server,
            store,
            plugin,
            catalogue,
        }
    }

    /// What `ana`, of a client that may change things, is answered, on a connection
    /// and with a session of its own. It fits the contract, or this panics.
    pub fn asks(&self, method: &str, path: &str) -> Said {
        self.asks_with(method, path, "")
    }

    /// The same, with a body.
    pub fn asks_with(&self, method: &str, path: &str, body: &str) -> Said {
        let mut browser = self.console.signed_in(&self.console.admin);
        let headers = if method == "GET" {
            &LOOKS[..]
        } else {
            &CHANGES
        };
        let said = browser.asks(method, &format!("/api/v1{path}"), headers, body);
        let said = said.expect("an answer");
        fits(method, path, said.status, &said.json());
        said
    }

    /// A good answer to a look.
    pub fn looks(&self, path: &str) -> Value {
        let said = self.asks("GET", path);
        assert_eq!(said.status, 200, "{path}: {}", said.json());
        said.json()
    }
}

/// The contract of the API.
pub static CONTRACT: LazyLock<Value> = LazyLock::new(|| {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../console/api/openapi.yaml"
    );
    let text = std::fs::read_to_string(file).unwrap();
    // It nests deeper than a file of settings does.
    json_of(config::tree(&text, 64).unwrap())
});

/// What is written in YAML. A file of settings has no `null`, and the contract does.
fn json_of(node: Node) -> Value {
    match node {
        Node::Text(text, true) if text == "null" => Value::Null,
        Node::List(items) => items.into_iter().map(json_of).collect(),
        Node::Map(fields) => {
            let fields = fields.into_iter();
            fields.map(|(name, node)| (name, json_of(node))).collect()
        }
        text => config::json(text),
    }
}

/// An operation of the contract.
pub struct Written {
    pub method: String,
    pub path: &'static str,
    pub says: &'static Value,
}

/// Every operation, by its name.
pub static CALLS: LazyLock<BTreeMap<&'static str, Written>> = LazyLock::new(|| {
    let mut all = BTreeMap::new();
    for (path, there) in CONTRACT["paths"].as_object().unwrap() {
        for (method, says) in there.as_object().unwrap() {
            let Some(id) = says["operationId"].as_str() else {
                continue;
            };
            let method = method.to_uppercase();
            all.insert(id, Written { method, path, says });
        }
    }
    all
});

/// Panics unless this is an answer that the contract has for a request, and says
/// where it is not.
pub fn fits(method: &str, path: &str, status: u16, answer: &Value) {
    let path = path.split('?').next().unwrap();
    let is_it = |written: &&Written| {
        let (written_as, came) = (written.path.split('/'), path.split('/'));
        let same = |(one, other): (&str, &str)| one == other || one.starts_with('{');
        written.method == method
            && written_as.clone().count() == came.clone().count()
            && written_as.zip(came).all(same)
    };
    let call = CALLS.values().find(is_it);
    let call = call.unwrap_or_else(|| panic!("{method} {path} is not in the contract"));
    let responses = &call.says["responses"];
    let kind = if status < 400 {
        "application/json"
    } else {
        "application/problem+json"
    };
    let mut response = responses.get(status.to_string());
    if status >= 400 {
        response = response.or(responses.get("default"));
    }
    let response = response.unwrap_or_else(|| panic!("{method} {path}: a {status} is not there"));
    let schema = &pointed(response)["content"][kind]["schema"];
    if let Err(why) = check(schema, answer, "") {
        panic!("{method} {path}, {status}: {why}\n{answer:#}");
    }
}

/// What a `$ref` points to, or the same.
pub fn pointed(schema: &'static Value) -> &'static Value {
    match schema["$ref"].as_str() {
        Some(_) => pointed_by(&schema["$ref"]),
        None => schema,
    }
}

/// Whether a value is what a schema says, and has no field that it does not know:
/// JSON Schema would let one pass, and a contract does not.
fn check(schema: &'static Value, value: &Value, at: &str) -> Result<(), String> {
    let known = known(schema, value, at)?;
    let fields = value.as_object().into_iter().flat_map(|all| all.keys());
    let mut more = fields.filter(|name| known.as_ref().is_some_and(|known| !known.contains(*name)));
    match more.next() {
        Some(name) => Err(format!("{at}/{name}: the contract has no {name:?}")),
        None => Ok(()),
    }
}

/// The fields of a value that a schema knows, whichever of its parts does, if the
/// value is what it says; `None` if it says nothing of fields. By the words of JSON
/// Schema that the contract uses: another word panics, and is written here.
fn known(
    schema: &'static Value,
    value: &Value,
    at: &str,
) -> Result<Option<BTreeSet<String>>, String> {
    let mut all: Option<BTreeSet<String>> = None;
    let mut knows = |more: Option<BTreeSet<String>>| {
        if let Some(more) = more {
            all.get_or_insert_default().extend(more);
        }
    };
    let wrong = |why: String| Err(format!("{}: {why}", if at.is_empty() { "/" } else { at }));
    let schema = schema
        .as_object()
        .unwrap_or_else(|| panic!("{at}: {schema} is no schema"));
    for (word, says) in schema {
        let number = || says.as_i64().unwrap();
        let count = || i64::try_from(value.as_array().map_or(0, Vec::len)).unwrap();
        let fields = value.as_object();
        match word.as_str() {
            "description" | "title" | "default" | "examples" => {}
            // It says which one of the `oneOf` beside it to read, and that is checked:
            // alone it would let anything pass.
            "discriminator" if schema.contains_key("oneOf") => {}
            "$ref" => knows(known(pointed_by(says), value, at)?),
            "type" => {
                let is = |kind: &Value| match kind.as_str().unwrap() {
                    "object" => value.is_object(),
                    "array" => value.is_array(),
                    "string" => value.is_string(),
                    "boolean" => value.is_boolean(),
                    "integer" => value.is_i64() || value.is_u64(),
                    "number" => value.is_number(),
                    "null" => value.is_null(),
                    other => panic!("the type {other}"),
                };
                let good = says
                    .as_array()
                    .map_or_else(|| is(says), |all| all.iter().any(is));
                if !good {
                    return wrong(format!("{value} is not of the type {says}"));
                }
            }
            "const" if value != says => return wrong(format!("{value} is not {says}")),
            "enum" if !says.as_array().unwrap().contains(value) => {
                return wrong(format!("{value} is not one of {says}"));
            }
            "const" | "enum" => {}
            "required" => {
                for name in says.as_array().unwrap() {
                    if fields.is_some_and(|all| !all.contains_key(name.as_str().unwrap())) {
                        return wrong(format!("{name} is not there"));
                    }
                }
            }
            "properties" => {
                for (name, value) in fields.into_iter().flatten() {
                    if let Some(schema) = says.get(name) {
                        check(schema, value, &format!("{at}/{name}"))?;
                    }
                }
                knows(says.as_object().map(|all| all.keys().cloned().collect()));
            }
            "additionalProperties" => {
                let known = schema.get("properties");
                for (name, value) in fields.into_iter().flatten() {
                    if known.is_some_and(|known| known.get(name).is_some()) {
                        continue;
                    }
                    match says.as_bool() {
                        Some(true) => {}
                        Some(false) => return wrong(format!("the contract has no {name:?}")),
                        None => check(says, value, &format!("{at}/{name}"))?,
                    }
                }
                knows(fields.map(|all| all.keys().cloned().collect()));
            }
            "items" => {
                for (number, item) in value.as_array().into_iter().flatten().enumerate() {
                    check(says, item, &format!("{at}/{number}"))?;
                }
            }
            "allOf" => {
                for schema in says.as_array().unwrap() {
                    knows(known(schema, value, at)?);
                }
            }
            "oneOf" | "anyOf" => {
                let all = says.as_array().unwrap().iter();
                let tried: Vec<_> = all.map(|one| known(one, value, at)).collect();
                let good = tried.iter().filter(|one| one.is_ok()).count();
                if good == 0 || word == "oneOf" && good > 1 {
                    let why: Vec<_> = tried.into_iter().filter_map(Result::err).collect();
                    return wrong(format!("fits {good} of {word}: {}", why.join("; or ")));
                }
                tried.into_iter().flatten().for_each(&mut knows);
            }
            "minimum" if value.as_i64().is_some_and(|value| value < number()) => {
                return wrong(format!("{value} is less than {says}"));
            }
            "maximum" if value.as_i64().is_some_and(|value| value > number()) => {
                return wrong(format!("{value} is more than {says}"));
            }
            "minItems" if value.is_array() && count() < number() => {
                return wrong(format!("fewer than {says} items"));
            }
            "maxItems" if value.is_array() && count() > number() => {
                return wrong(format!("more than {says} items"));
            }
            "minLength" if value.as_str().is_some_and(str::is_empty) => {
                return wrong("is empty".to_owned());
            }
            "minimum" | "maximum" | "minItems" | "maxItems" | "minLength" => {}
            "pattern" => {
                // The one form there is: so many hexadecimal digits.
                let digits = says.as_str().unwrap().strip_prefix("^[0-9a-f]{");
                let digits = digits.and_then(|rest| rest.strip_suffix("}$"));
                let digits: usize = digits
                    .and_then(|digits| digits.parse().ok())
                    .expect("a form");
                let is_hex = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
                let good = |text: &str| text.len() == digits && text.bytes().all(is_hex);
                if value.as_str().is_some_and(|text| !good(text)) {
                    return wrong(format!("{value} does not fit {says}"));
                }
            }
            "format" if says == "date-time" => {
                if value.as_str().is_some_and(|text| !is_a_time(text)) {
                    return wrong(format!("{value} is not a time in UTC"));
                }
            }
            other => panic!("{at}: the contract says {other:?}, which nothing checks here"),
        }
    }
    Ok(all)
}

fn pointed_by(at: &'static Value) -> &'static Value {
    let at = at.as_str().unwrap();
    CONTRACT.pointer(at.strip_prefix('#').unwrap()).expect(at)
}

/// `2026-12-27T18:20:33Z`, with decimals or with none.
fn is_a_time(text: &str) -> bool {
    let Some((seconds, rest)) = text.split_at_checked(19) else {
        return false;
    };
    let form = "0000-00-00T00:00:00".bytes();
    let same = |(byte, form): (u8, u8)| match form {
        b'0' => byte.is_ascii_digit(),
        form => byte == form,
    };
    let decimals = rest
        .strip_suffix('Z')
        .map(|rest| rest.strip_prefix('.').unwrap_or(rest));
    let whole = rest == "Z";
    seconds.bytes().zip(form).all(same)
        && (whole
            || decimals.is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())))
}

/// Every file of a folder of the examples, by its path in it, and what it has.
fn examples(folder: &str) -> Vec<(String, Value)> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../console/api/examples/");
    let (root, mut all) = (std::path::Path::new(root).join(folder), Vec::new());
    let mut folders = vec![root.clone()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let name = path.strip_prefix(&root).unwrap().to_str().unwrap();
            all.push((name.to_owned(), serde_json::from_str(&text).unwrap()));
        }
    }
    all
}

/// They fit by the checker of the page, which is another.
#[test]
fn every_example_of_the_contract_fits_it() {
    let all = examples("v1");
    assert_eq!(
        all.len(),
        CALLS.len() - 1,
        "one each, and none of a sign-out"
    );
    for (name, example) in &all {
        // `clients/_name/tickets.GET.json`
        let (path, method) = name
            .strip_suffix(".json")
            .unwrap()
            .rsplit_once('.')
            .unwrap();
        let path = path.split('/').map(|part| match part.strip_prefix('_') {
            Some(name) => format!("/{{{name}}}"),
            None => format!("/{part}"),
        });
        let path: String = path.collect();
        let mut calls = CALLS.values();
        let call = calls.find(|call| call.path == path && call.method == method);
        let responses = call.expect(name).says["responses"].as_object().unwrap();
        let good = responses
            .keys()
            .find(|status| status.starts_with('2'))
            .unwrap();
        fits(method, &path, good.parse().unwrap(), example);
    }
    let problems = examples("problems");
    assert_eq!(problems.len(), 24);
    for (name, problem) in &problems {
        let status = problem["status"].as_u64().unwrap();
        // The one that signs in may be answered any of them.
        let schema = match name.as_str() {
            "not_signed_in.json" => "SignedOut",
            _ => "Problem",
        };
        let schema = &CONTRACT["components"]["schemas"][schema];
        assert_eq!(check(schema, problem, ""), Ok(()), "{name}, {status}");
    }
}

/// An answer of each kind of call, broken in each way: at which place, and what is
/// said. A place that is not there comes in.
#[test]
fn an_example_that_is_broken_does_not_fit() {
    let all: BTreeMap<_, _> = examples("v1").into_iter().collect();
    let gone = "is not there";
    for (name, schema, at, value, why) in [
        // Left out.
        ("status.GET.json", "Status", "/node", None, gone),
        (
            "status.GET.json",
            "Status",
            "/comparison/last/found/gone",
            None,
            gone,
        ),
        ("objects.GET.json", "Objects", "/items/0/id", None, gone),
        ("objects.GET.json", "Objects", "/next", None, gone),
        (
            "plugin.GET.json",
            "Plugin",
            "/capabilities/supports/0/class",
            None,
            gone,
        ),
        // There is none, and there has to be.
        (
            "status.GET.json",
            "Status",
            "/can_serve",
            Some(json!(null)),
            "of the type",
        ),
        (
            "nodes.GET.json",
            "Nodes",
            "/items/0/since",
            Some(json!(null)),
            "of the type",
        ),
        (
            "clients.GET.json",
            "Clients",
            "/items",
            Some(json!(null)),
            "of the type",
        ),
        // Another kind.
        (
            "server.GET.json",
            "Server",
            "/in_lab",
            Some(json!("no")),
            "of the type",
        ),
        (
            "metrics.GET.json",
            "Metrics",
            "/items/0/samples/0/value",
            Some(json!("1")),
            "oneOf",
        ),
        (
            "status.GET.json",
            "Status",
            "/comparison/every_seconds",
            Some(json!(1.5)),
            "of the type",
        ),
        // Not one of its values.
        (
            "status.GET.json",
            "Status",
            "/backend/state",
            Some(json!("well")),
            "is not one of",
        ),
        (
            "status.GET.json",
            "Status",
            "/degraded/0/code",
            Some(json!("other")),
            "is not one of",
        ),
        (
            "plugin.GET.json",
            "Plugin",
            "/capabilities/storage",
            Some(json!("resident")),
            "is not one of",
        ),
        // Beyond its limits, or of another form.
        (
            "status.GET.json",
            "Status",
            "/comparison/every_seconds",
            Some(json!(0)),
            "is less than",
        ),
        (
            "status.GET.json",
            "Status",
            "/node/id",
            Some(json!("5F3A91C2")),
            "does not fit",
        ),
        (
            "status.GET.json",
            "Status",
            "/at",
            Some(json!("yesterday")),
            "is not a time",
        ),
        // One more, which may be what nobody was to see.
        (
            "status.GET.json",
            "Status",
            "/password",
            Some(json!("x")),
            "the contract has no",
        ),
        (
            "objects.GET.json",
            "Objects",
            "/items/0/material",
            Some(json!("x")),
            "the contract has no",
        ),
        (
            "clients/_name.GET.json",
            "ClientDetail",
            "/users/0/password_hash",
            Some(json!("x")),
            "the contract has no",
        ),
        (
            "metrics.GET.json",
            "Metrics",
            "/items/0/client",
            Some(json!("x")),
            "the contract has no",
        ),
        // Though the schema is of two parts, and each knows but its own.
        (
            "clients/_name.GET.json",
            "ClientDetail",
            "/password_hash",
            Some(json!("x")),
            "the contract has no",
        ),
        (
            "configuration/description.GET.json",
            "Description",
            "/settings/0/value",
            Some(json!("x")),
            "the contract has no",
        ),
    ] {
        let schema = CONTRACT
            .pointer(&format!("/components/schemas/{schema}"))
            .expect(schema);
        let mut broken = all[name].clone();
        assert_eq!(check(schema, &broken, ""), Ok(()), "{name}");
        let (place, field) = at.rsplit_once('/').unwrap();
        let place = broken
            .pointer_mut(place)
            .unwrap_or_else(|| panic!("{name} has no {place}"));
        match value {
            Some(value) => place[field] = value,
            None => drop(place.as_object_mut().unwrap().remove(field).expect(at)),
        }
        let said = check(schema, &broken, "").expect_err(at);
        assert!(said.contains(why), "{name}, {at}: {said}");
    }
}

#[test]
fn what_does_not_fit_the_contract_is_found() {
    let good = json!({
        "this": "5f3a91c2",
        "items": [{ "id": "5f3a91c2", "address": null, "since": "2026-12-24T07:02:11.5Z" }],
    });
    fits("GET", "/nodes", 200, &good);
    let schema = &CONTRACT["components"]["schemas"]["Nodes"];
    let status = &CONTRACT["components"]["schemas"]["BackendState"];
    for (at, value, why) in [
        ("/this", Value::Null, "is not of the type"),
        ("/items", json!({}), "is not of the type"),
        (
            "/items/0/since",
            "2026-12-24 07:02:11Z".into(),
            "is not a time",
        ),
        (
            "/items/0/since",
            "2026-12-24T07:02:11+00:00".into(),
            "is not a time",
        ),
        (
            "/items/0",
            json!({ "id": "x", "address": "y" }),
            "is not there",
        ),
    ] {
        let mut wrong = good.clone();
        *wrong.pointer_mut(at).unwrap() = value;
        let said = check(schema, &wrong, "").unwrap_err();
        assert!(said.starts_with(at) && said.contains(why), "{said}");
    }
    let mut more = good;
    more["items"][0]["secret"] = "x".into();
    assert!(
        check(schema, &more, "")
            .unwrap_err()
            .contains("the contract has no")
    );
    for (state, good) in [("ok", true), ("well", false)] {
        let state = json!({ "state": state, "why": null });
        assert_eq!(check(status, &state, "").is_ok(), good);
    }
}
