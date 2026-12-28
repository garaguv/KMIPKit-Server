//! How the server is, well and not, and the nodes.

use std::time::Duration;

use kmipkit_server_core::core::Settings;
use serde_json::json;

use super::super::testing::Lab;

fn codes(reasons: &serde_json::Value) -> Vec<&str> {
    let all = reasons.as_array().unwrap().iter();
    all.map(|reason| reason["code"].as_str().unwrap()).collect()
}

#[test]
fn the_status_says_what_is_wrong_and_is_told_with_the_catalogue_away() {
    let lab = Lab::with(Settings {
        compare_interval: Duration::from_secs(7200),
        ..Settings::default()
    });
    lab.server.core.pass();
    let status = lab.looks("/status");
    assert_eq!(status["can_serve"], true, "{status}");
    assert_eq!(
        (&status["cannot_serve"], &status["degraded"]),
        (&json!([]), &json!([]))
    );
    assert_eq!(status["backend"], json!({ "state": "ok", "why": null }));
    assert_eq!(status["restored"], json!(null));
    let none = json!({ "every_seconds": 7200, "last": null, "failed": null });
    assert_eq!(status["comparison"], none);
    assert_eq!(status["node"]["id"], lab.server.node.0);
    assert_eq!(status["under_way"], json!([]));

    // What a comparison found, and what somebody asked for.
    lab.server.core.compare(&|| false, &mut |_| ()).unwrap();
    lab.server.under_way.lock().unwrap().push("comparison");
    let status = lab.looks("/status");
    assert_eq!(status["under_way"], json!(["comparison"]));

    // Whoever is in sees that nothing can be served, and why.
    let mut browser = lab.console.signed_in(&lab.console.admin);
    lab.plugin.set_away(true);
    lab.server.core.pass();
    lab.store.away(true);
    let headers = &crate::console::tests::LOOKS;
    let said = browser.asks("GET", "/api/v1/status", headers, "").unwrap();
    let status = said.json();
    super::super::testing::fits("GET", "/status", said.status, &status);
    assert_eq!(status["can_serve"], false, "{status}");
    assert_eq!(codes(&status["cannot_serve"]), ["catalogue"]);
    assert_eq!(codes(&status["degraded"]), ["backend"]);
    assert_eq!(status["backend"]["state"], "down");
    let text = status["cannot_serve"][0]["text"].as_str().unwrap();
    assert!(text.starts_with("the catalogue: "), "{text}");
    // And what has a line does not answer.
    let said = browser.asks("GET", "/api/v1/nodes", headers, "").unwrap();
    assert_eq!(said.code(), "catalogue_unavailable");
}

#[test]
fn the_nodes_are_those_that_have_the_catalogue_open() {
    let lab = Lab::new();
    let other = lab.catalogue.open("fake").unwrap();
    let nodes = lab.looks("/nodes");
    assert_eq!(nodes["this"], lab.server.node.0);
    let ids: Vec<_> = nodes["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| &one["id"])
        .collect();
    assert_eq!(ids, [&json!(lab.server.node.0), &json!(other.node())]);
    let lines = "SELECT client, user_name, door, outcome FROM audit WHERE operation = $1";
    let lines = lab
        .catalogue
        .look(|client| client.query(lines, &[&"console: listNodes"]));
    let lines = lines.unwrap();
    assert_eq!(lines.len(), 1);
    let line: Vec<String> = (0..4).map(|column| lines[0].get(column)).collect();
    assert_eq!(line, ["admin", "ana", "console json", "success"]);
}
