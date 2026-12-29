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
fn what_the_server_and_its_plugin_are_is_told_with_nothing_to_ask() {
    let lab = Lab::new();
    let server = lab.looks("/server");
    assert_eq!(server["product"]["vendor"], "Acme");
    assert_eq!(server["product"]["source"], "https://example.com/acme-kms");
    let addresses = json!({
        "kmip": "127.0.0.1:5696",
        "https": null,
        "console": "127.0.0.1:9443",
        "metrics": null,
    });
    assert_eq!(server["addresses"], addresses);
    assert_eq!(server["node"], lab.looks("/status")["node"]);
    let kmip = &server["kmip"];
    assert_eq!(kmip["versions"], json!(["2.0", "2.1", "3.0"]));
    let operations = kmip["operations"].as_array().unwrap();
    for one in [
        json!({ "name": "DiscoverVersions", "versions": ["2.0", "2.1", "3.0"] }),
        json!({ "name": "Create", "versions": ["2.0", "2.1", "3.0"] }),
        json!({ "name": "Deactivate", "versions": ["3.0"] }),
    ] {
        assert!(operations.contains(&one), "{one}: {operations:?}");
    }
    // The TLS of a server by default is not that of the profiles.
    assert_eq!(kmip["profiles"], json!([]));

    let plugin = lab.looks("/plugin");
    assert_eq!(
        (&plugin["name"], &plugin["process"]),
        (&json!("fake"), &json!(null))
    );
    let can = lab.server.core.gate().capabilities();
    assert_eq!(plugin["calls"]["at_once"], can.max_concurrent);
    let supports = plugin["capabilities"]["supports"].as_array().unwrap();
    assert_eq!(supports.len(), can.supports.len());
    let aes = json!({ "call": "CreateKey", "class": "Symmetric", "algorithm": "AES",
        "lengths": [128, 192, 256] });
    assert!(supports.contains(&aes), "{supports:?}");

    // Neither the catalogue nor the backend is asked.
    let mut browser = lab.console.signed_in(&lab.console.admin);
    lab.store.away(true);
    lab.plugin.set_away(true);
    lab.server.core.pass();
    let mut looks = |path: &str| {
        let headers = &crate::console::tests::LOOKS;
        let said = browser
            .asks("GET", &format!("/api/v1{path}"), headers, "")
            .unwrap();
        super::super::testing::fits("GET", path, said.status, &said.json());
        (said.status, said.json())
    };
    assert_eq!(looks("/server"), (200, server));
    let (status, plugin) = looks("/plugin");
    assert_eq!((status, &plugin["backend"]["state"]), (200, &json!("down")));
    assert_eq!(looks("/metrics").0, 200);
}

/// The two are one: whoever has an alarm on the page of Prometheus sees that number.
#[test]
fn the_metrics_are_those_of_the_page() {
    let lab = Lab::new();
    let page = || {
        let numbers = lab.console.door.numbers();
        lab.server.metrics.text(&numbers, (false, false))
    };
    lab.looks("/status");
    let (before, metrics) = (page(), lab.looks("/metrics"));
    let items = metrics["items"].as_array().unwrap();
    let kinds: Vec<_> = items
        .iter()
        .map(|one| format!("# TYPE {} {}", one["name"], one["type"]).replace('"', ""))
        .collect();
    let written: Vec<_> = before
        .lines()
        .filter(|line| line.starts_with("# TYPE "))
        .collect();
    assert_eq!(kinds, written);
    let named = |name: &str| items.iter().find(|one| one["name"] == name).expect(name);
    let asked = named("kmipkit_console_requests_total")["samples"]
        .as_array()
        .unwrap();
    let status = json!({ "labels": { "call": "getStatus", "result": "success" }, "value": 1.0 });
    assert!(asked.contains(&status), "{asked:?}");
    let took = &named("kmipkit_console_request_duration_seconds")["samples"];
    let of_the_status = took.as_array().unwrap().iter();
    let mut of_the_status = of_the_status.filter(|one| one["labels"]["call"] == "getStatus");
    let of_the_status = of_the_status.next().unwrap();
    assert_eq!(of_the_status["count"], 1);
    let last = of_the_status["buckets"].as_array().unwrap().last().unwrap();
    assert_eq!(last, &json!({ "up_to": null, "count": 1 }));
    // Nobody looked at the catalogue here: there is no number, and the metric is there.
    assert_eq!(named("kmipkit_journal_open")["samples"], json!([]));
}

/// None of the family says anything that only the server is to know, well or not, by
/// any way of writing it.
#[test]
fn no_secret_is_in_what_the_server_says_of_itself() {
    let lab = Lab::new();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let token = browser.cookie().split_once('=').unwrap().1.to_owned();
    let config = lab.catalogue.config();
    let secrets = [
        crate::console::tests::PASSWORD.to_owned(),
        config.password.to_string(),
        crate::settings::tests::HASH.to_owned(),
        // What the server keeps of it.
        token.clone(),
        openssl::sha::sha256(token.as_bytes())
            .map(|b| format!("{b:02x}"))
            .concat(),
    ];
    let mut looks = || {
        let mut all = String::new();
        for path in ["/status", "/server", "/plugin", "/metrics", "/nodes"] {
            let headers = &crate::console::tests::LOOKS;
            let said = browser
                .asks("GET", &format!("/api/v1{path}"), headers, "")
                .unwrap();
            all += &format!("{:?} {}", said.headers(), said.json());
        }
        all
    };
    let mut all = looks();
    lab.store.away(true);
    lab.plugin.set_away(true);
    lab.server.core.pass();
    all += &looks();
    for secret in &secrets {
        assert!(secret.len() >= 8, "short enough to be there by chance");
        let hex: String = secret.bytes().map(|byte| format!("{byte:02x}")).collect();
        let base64 = openssl::base64::encode_block(secret.as_bytes());
        for form in [
            secret,
            &hex,
            &hex.to_uppercase(),
            base64.trim_end_matches('='),
        ] {
            assert!(!all.contains(form), "a secret is told");
        }
    }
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
