//! What the overview is told, well and not.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::super::objects::tests::{plant, plant_in};
use super::super::testing::{Lab, fits};
use crate::console::tests::LOOKS;

fn lines(lab: &Lab) -> i64 {
    let count = "SELECT count(*) FROM audit WHERE operation = 'console: getSummary'";
    let count = lab.catalogue.look(|client| client.query_one(count, &[]));
    count.unwrap().get(0)
}

#[test]
fn the_objects_are_counted_by_type_and_state_once_for_everybody() {
    let lab = Lab::new();
    let summary = lab.looks("/summary");
    assert_eq!(summary["objects"]["total"], 0, "{summary}");
    let again = || *super::locked(&lab.server.overview.counting) = None;
    plant(&lab, "one", "app", &[]);
    plant(&lab, "two", "other-app", &[]);
    kmipkit_server_core::core::tenants::add_tenant(&*lab.store, "acme").unwrap();
    plant_in(&lab, "acme", "one", "acme-app", &[]);
    // It was counted a moment ago.
    assert_eq!(lab.looks("/summary")["objects"], summary["objects"]);
    again();
    let objects = &lab.looks("/summary")["objects"];
    assert_eq!(objects["total"], 3, "{objects}");
    // Those of the list are the same.
    assert_eq!(lab.looks("/objects")["found"]["count"], 3);
    let items = objects["items"].as_array().unwrap();
    let sum: u64 = items.iter().map(|one| one["count"].as_u64().unwrap()).sum();
    assert_eq!(sum, 3);
    assert!(!objects.to_string().contains("app"), "no client is named");

    // While somebody counts them nobody waits.
    again();
    let turn = lab.server.overview.counting.lock().unwrap();
    plant(&lab, "three", "app", &[]);
    assert_eq!(&lab.looks("/summary")["objects"], objects);
    drop(turn);
    // Those there were stay, with their time, if they cannot be counted; and none leaves a line.
    let mut browser = lab.console.signed_in(&lab.console.admin);
    lab.store.away(true);
    let said = browser.asks("GET", "/api/v1/summary", &LOOKS, "").unwrap();
    assert_eq!((said.status, &said.json()["objects"]), (200, objects));
    lab.store.away(false);
    assert_eq!(lines(&lab), 0);
}

#[test]
fn what_was_done_since_it_is_watched_is_told() {
    let lab = Lab::new();
    let (overview, stop) = (&lab.server.overview, AtomicBool::new(false));
    let items = lab.console.door.numbers().items;
    let calls = lab.server.core.gate().counts().calls;
    std::thread::scope(|scope| {
        scope.spawn(|| overview.watch((items, calls), &stop));
        let until = Instant::now() + Duration::from_secs(20);
        while super::locked(&overview.worked).is_empty() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        items.count("Get", "success", Duration::from_millis(3));
        items.count("Get", "ItemNotFound", Duration::from_millis(3));
        items.count("Sign", "success", Duration::from_millis(20));
        let summary = lab.looks("/summary");
        let requests = &summary["requests"];
        assert_eq!(
            (&requests["all"]["count"], &requests["all"]["failed"]),
            (&json!(3), &json!(1))
        );
        assert_eq!(
            requests["failures"],
            json!([{ "reason": "ItemNotFound", "count": 1 }])
        );
        assert_eq!(requests["operations"][0]["operation"], "Get");
        assert_eq!(requests["operations"][0]["work"]["p95_seconds"], 0.005);
        assert_eq!(
            requests["minutes"][0]["operations"],
            json!({ "Get": 2, "Sign": 1 })
        );
        let most = lab.console.door.numbers().most;
        assert_eq!(summary["connections"]["most"], most);
        // The next look sees them.
        while Instant::now() < until {
            let per_second = lab.looks("/summary")["requests"]["per_second"].clone();
            if per_second["most"].as_f64().unwrap() > 0.0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(Instant::now() < until, "nobody saw them");
        stop.store(true, Ordering::SeqCst);
    });
}

fn service<'a>(infrastructure: &'a Value, name: &str) -> &'a Value {
    let all = infrastructure["services"].as_array().unwrap();
    all.iter().find(|one| one["name"] == name).expect(name)
}

#[test]
fn the_infrastructure_says_what_is_on_and_what_is_off() {
    let lab = Lab::new();
    lab.server.core.pass();
    let now = lab.looks("/infrastructure");
    let state = |name| service(&now, name)["state"].clone();
    assert_eq!(state("kmip"), "active");
    assert_eq!(service(&now, "kmip")["address"], "127.0.0.1:5696");
    assert_eq!(service(&now, "kmip")["tls"], json!(["1.2", "1.3"]));
    let off = json!({ "name": "https", "state": "off", "address": null, "tls": [],
        "connections": null });
    assert_eq!(service(&now, "https"), &off);
    // The one that asks is in it.
    assert!(
        service(&now, "console")["connections"]["open"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert_eq!(
        (state("metrics"), state("plugin")),
        (json!("off"), json!("active"))
    );
    assert_eq!(state("postgresql"), "active");
    assert!(now["postgresql"]["database_bytes"].as_u64().unwrap() > 0);
    assert_eq!(now["plugin"]["name"], "fake");
    #[cfg(target_os = "linux")]
    {
        assert!(now["memory"]["server_bytes"].as_u64().unwrap() > 0, "{now}");
        assert!(now["files"]["open"].as_u64().unwrap() > 0, "{now}");
        assert_eq!(now["processor"]["load"].as_array().unwrap().len(), 3);
    }
    // Nobody watches the processor in this test, and no number is made up.
    assert_eq!(now["processor"]["used"], Value::Null);

    let mut browser = lab.console.signed_in(&lab.console.admin);
    lab.store.away(true);
    lab.plugin.set_away(true);
    lab.server.core.pass();
    let mut asks = || {
        let said = browser
            .asks("GET", "/api/v1/infrastructure", &LOOKS, "")
            .unwrap();
        fits("GET", "/infrastructure", said.status, &said.json());
        said.json()
    };
    // It was asked a moment ago.
    assert_eq!(asks()["postgresql"], now["postgresql"]);
    *super::locked(&lab.server.overview.database) = None;
    let now = asks();
    assert_eq!(now["postgresql"], Value::Null);
    for name in ["postgresql", "plugin"] {
        assert_eq!(service(&now, name)["state"], "failing", "{name}");
    }
    assert_eq!(now["plugin"]["backend"]["state"], "down");
}

/// Neither how PostgreSQL is reached, nor where any file is, nor a client.
#[test]
fn nothing_that_is_only_of_the_server_is_told() {
    let lab = Lab::new();
    let config = lab.catalogue.config();
    let all = format!("{} {}", lab.looks("/infrastructure"), lab.looks("/summary"));
    let secrets = [
        &*config.password.to_string(),
        &*config.user,
        &*config.database,
        &*config.schema,
    ]
    .map(ToOwned::to_owned);
    for (at, secret) in secrets.iter().enumerate() {
        // The name of the product may be that of a user.
        assert!(!all.contains(&format!("\"{secret}")), "the {at} is told");
    }
}
