//! The table against the contract, and every call that is built, asked.

use std::collections::BTreeSet;

use kmipkit_server_core::core::tenants::add_tenant;
use serde_json::Value;

use super::testing::{CALLS, Lab};
use super::*;
use crate::console::tests::{CHANGES, LOOKS};

/// The calls of the contract that are not built yet. One that is built goes out of
/// here, and nothing comes in but with a new call of the contract.
const NOT_BUILT: &[&str] = &[
    // Those that change something, which come after.
    "changeConfiguration",
    "readConfigurationAgain",
    "getComparisonRun",
    "runComparison",
    "stopComparison",
    "getAdoption",
    "adoptKeys",
    "stopAdoption",
    "acceptRestored",
];

/// Those of `console.rs`.
const OF_THE_SESSION: [&str; 3] = ["getSession", "signIn", "signOut"];

#[test]
fn the_table_is_what_the_contract_says() {
    let built: BTreeSet<_> = TABLE.iter().map(|call| call.id).collect();
    assert_eq!(built.len(), TABLE.len(), "one is there twice");
    let not_built: BTreeSet<_> = NOT_BUILT.iter().copied().collect();
    let both: Vec<_> = built.intersection(&not_built).collect();
    assert!(both.is_empty(), "built, and still in NOT_BUILT: {both:?}");
    let known = built.iter().chain(&not_built).chain(&OF_THE_SESSION);
    let known: BTreeSet<_> = known.copied().collect();
    let written: BTreeSet<_> = CALLS.keys().copied().collect();
    assert_eq!(known, written);

    for (id, call) in CALLS.iter() {
        let needs = call.says.get("x-needs");
        let is_built = !not_built.contains(id);
        assert_eq!(
            needs.is_none(),
            is_built,
            "{id}: `x-needs` says what one that is not built lacks"
        );
    }
    for call in TABLE {
        let (id, written) = (call.id, &CALLS[call.id]);
        let says = written.says;
        assert_eq!(
            (call.method, call.path),
            (&*written.method, written.path),
            "{id}"
        );
        let may = match call.may {
            May::Look => "look",
            May::Change => "change",
            May::Kmip => "kmip",
        };
        assert_eq!(says["x-permission"], may, "{id}");
        assert_eq!(says["x-audit"], call.line != Line::None, "{id}");
        assert_eq!(says["x-prolongs-the-session"], call.prolongs, "{id}");
        assert!(
            says["responses"].get(call.status.to_string()).is_some(),
            "{id}"
        );
        let parameters = says["parameters"].as_array().into_iter().flatten();
        let parameters = parameters.map(testing::pointed);
        // What is built after is refused until then.
        let query = parameters.filter(|one| one["in"] == "query" && one["x-stage"].is_null());
        let query: BTreeSet<_> = query.map(|one| one["name"].as_str().unwrap()).collect();
        assert_eq!(
            call.query.iter().copied().collect::<BTreeSet<_>>(),
            query,
            "{id}"
        );
    }
}

/// Each call of the table once, with what it needs to be asked: the lab compares the
/// answer with its schema.
#[test]
fn every_call_answers_as_the_contract_says() {
    let lab = Lab::new();
    kmip::tests::lets_in(&lab.console, false);
    super::objects::tests::plant(&lab, "an-object", "app", &[]);
    // There is more than one tenant.
    add_tenant(&*lab.store, "acme").unwrap();
    super::objects::tests::plant_in(&lab, "acme", "an-object", "acme-app", &[]);
    let version = &lab.looks("/configuration")["version"];
    let proposal = serde_json::json!({ "version": version, "configuration": {} });
    let asked: &[(&str, &str, &str, Value)] = &[
        ("getStatus", "GET", "/status", Value::Null),
        ("getServer", "GET", "/server", Value::Null),
        ("getPlugin", "GET", "/plugin", Value::Null),
        ("getMetrics", "GET", "/metrics", Value::Null),
        ("getSummary", "GET", "/summary", Value::Null),
        ("getInfrastructure", "GET", "/infrastructure", Value::Null),
        ("listNodes", "GET", "/nodes", Value::Null),
        ("listClients", "GET", "/clients", Value::Null),
        ("getClient", "GET", "/clients/admin", Value::Null),
        (
            "listKmipUsers",
            "GET",
            "/clients/admin/kmip-users",
            Value::Null,
        ),
        ("listTickets", "GET", "/clients/admin/tickets", Value::Null),
        (
            "listDeniedCertificates",
            "GET",
            "/denied-certificates",
            Value::Null,
        ),
        ("listObjects", "GET", "/objects", Value::Null),
        ("getObject", "GET", "/objects/an-object", Value::Null),
        ("listJournal", "GET", "/journal", Value::Null),
        ("getKmip", "GET", "/kmip", Value::Null),
        (
            "askKmip",
            "POST",
            "/kmip/operations/Ping",
            serde_json::json!({}),
        ),
        (
            "describeKmip",
            "GET",
            "/kmip/description?version=3.0",
            Value::Null,
        ),
        ("getConfiguration", "GET", "/configuration", Value::Null),
        (
            "describeConfiguration",
            "GET",
            "/configuration/description",
            Value::Null,
        ),
        (
            "validateConfiguration",
            "POST",
            "/configuration/validate",
            proposal,
        ),
        ("listAuditLines", "GET", "/audit", Value::Null),
        ("getAuditChain", "GET", "/audit/chain", Value::Null),
        (
            "getAuditVerification",
            "GET",
            "/audit/verification",
            Value::Null,
        ),
        (
            "verifyAudit",
            "POST",
            "/audit/verification",
            serde_json::json!({}),
        ),
        ("getComparison", "GET", "/comparison", Value::Null),
    ];
    let asked_for: BTreeSet<_> = asked.iter().map(|(id, ..)| *id).collect();
    let table: BTreeSet<_> = TABLE.iter().map(|call| call.id).collect();
    assert_eq!(asked_for, table, "ask here each call of the table");
    // A PUT asks whether there is a call, and gets to none: no call has it.
    assert!(TABLE.iter().all(|call| call.method != "PUT"));
    assert!(CALLS.values().all(|call| call.method != "PUT"));
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let lines = || {
        let count = "SELECT count(*) FROM audit WHERE operation NOT LIKE 'console: sign%'";
        let count = lab.catalogue.look(|client| client.query_one(count, &[]));
        count.unwrap().get::<_, i64>(0)
    };
    let before = lines();
    for (id, _, path, body) in asked {
        let said = browser.asks(
            "PUT",
            &format!("/api/v1{path}"),
            &CHANGES,
            &body.to_string(),
        );
        let said = said.expect("an answer");
        assert_eq!(
            (said.status, &*said.code()),
            (405, "method_not_allowed"),
            "{id}"
        );
    }
    assert_eq!(lines(), before);
    // One after another in one session, with the catalogue there and then away: what
    // leaves a line is not done, and the rest is answered as before.
    let mut browser = lab.console.signed_in(&lab.console.admin);
    for away in [false, true] {
        lab.store.away(away);
        for &(id, method, path, ref body) in asked {
            let (headers, body) = match body {
                Value::Null => (&LOOKS[..], String::new()),
                body => (&CHANGES[..], body.to_string()),
            };
            let said = browser.asks(method, &format!("/api/v1{path}"), headers, &body);
            let said = said.expect("an answer");
            testing::fits(method, path, said.status, &said.json());
            let call = TABLE.iter().find(|call| call.id == id).expect(id);
            if away && matches!(call.line, Line::First | Line::WhenFound) {
                assert_eq!(said.code(), "catalogue_unavailable", "{id}");
            } else if away && call.line == Line::OfKmip {
                assert_eq!(said.json()["reason"], "GeneralFailure", "{id}");
            } else {
                assert_eq!(said.status, call.status, "{id}: {}", said.json());
            }
        }
    }
}
