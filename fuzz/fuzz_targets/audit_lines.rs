//! A file of the audit trail that somebody may have written in, as
//! `kmipkit-server audit verify` compares it with the catalogue. It never
//! says that a file fits if a line of it is not the one that was sent, or if
//! one is missing.
//!
//! In the input `<1` is the first half of the first line that was sent and
//! `>1` the second, and so to 9: a hash is not to be found by trying.
#![no_main]
#![allow(dead_code)]

#[path = "../../server/kmipkit-server/src/audit.rs"]
mod audit;
#[path = "../../server/kmipkit-server/src/config.rs"]
mod config;
#[path = "../../server/kmipkit-server/src/lab.rs"]
mod lab;
#[path = "../../server/kmipkit-server/src/plugin.rs"]
mod plugin;
#[path = "../../server/kmipkit-server/src/program.rs"]
mod program;
#[path = "../../server/kmipkit-server/src/settings.rs"]
mod settings;

use std::path::PathBuf;
use std::sync::{Arc, LazyLock};

use kmipkit_server_core::store::{AuditLine, RequestId, Store};
use kmipkit_server_postgres::PgStore;
use kmipkit_server_postgres::testing::TestCatalogue;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// What the root of the library has for its modules.
fn complain(why: impl std::fmt::Display) {
    drop(why.to_string());
}

struct Sent {
    store: Arc<PgStore>,
    /// Keeps the catalogue there.
    _catalogue: TestCatalogue,
    file: PathBuf,
    lines: Vec<String>,
}

impl Sent {
    fn new() -> Sent {
        let catalogue = TestCatalogue::new();
        let store = Arc::new(catalogue.open("fuzz").unwrap());
        let file = std::env::temp_dir().join(&catalogue.config().schema);
        let line = |number| AuditLine {
            request: RequestId([number; 16]),
            client: Some("a \"client\"\n".to_owned()),
            user: None,
            // Lines of both versions.
            door: (number % 2 == 0).then(|| "https json".to_owned()),
            operation: "Create".to_owned(),
            object: None,
            outcome: Some("success".to_owned()),
        };
        let mut transaction = store.begin().unwrap();
        let lines: Vec<_> = (1..=9).map(line).collect();
        transaction.audit("default", &lines).unwrap();
        transaction.commit().unwrap();
        let trail = audit::Trail::new(store.clone(), Some(audit::Outside::File(file.clone())));
        while trail.pass(|| ()) {}
        assert_eq!(trail.failed(), None);
        let lines: Vec<_> = std::fs::read_to_string(&file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len(), 9);
        Sent {
            store,
            _catalogue: catalogue,
            file,
            lines,
        }
    }

    /// The file an input is.
    fn written(&self, input: &str) -> String {
        let mut file = input.to_owned();
        for (number, line) in self.lines.iter().enumerate() {
            let (first, second) = line.split_at(line.len() / 2);
            file = file.replace(&format!("<{}", number + 1), first);
            file = file.replace(&format!(">{}", number + 1), second);
        }
        file
    }
}

/// Not of the thread: what is of it is dropped when the fuzzer ends, after
/// what the connections to the catalogue need.
static SENT: LazyLock<Sent> = LazyLock::new(Sent::new);

fuzz_target!(|input: &str| {
    let sent = &*SENT;
    let file = sent.written(input);
    std::fs::write(&sent.file, &file).unwrap();
    let Ok(found) = audit::compare(&sent.store, &[sent.file.to_str().unwrap()]) else {
        return;
    };
    // It fits: every line that says its place is the one of that place,
    // and there is one of each from the first to the last.
    let mut places = [false; 9];
    for line in file.split('\n') {
        let Ok(line) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(place @ 1..) = line["place"].as_u64() {
            let sent: Value = serde_json::from_str(&sent.lines[place as usize - 1]).unwrap();
            assert_eq!(line, sent);
            places[place as usize - 1] = true;
        }
    }
    let first = places.iter().position(|there| *there).unwrap();
    let last = places.iter().rposition(|there| *there).unwrap();
    assert!(
        places[first..=last].iter().all(|there| *there),
        "{places:?}"
    );
    assert_eq!(
        (found.first, found.last),
        (first as u64 + 1, last as u64 + 1)
    );
});
