//! What is of PostgreSQL and not of every `Store`: the schema changes, the
//! connection, and what an error says.

use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use kmipkit::protocol::Enumerated;
use kmipkit::spec::{ObjectType, State};
use kmipkit_server_core::store::{
    Attribute, AuditLine, JournalKind, KeyRef, Object, ObjectId, Search, SearchKey, Store,
    StoreError, UNIQUE_NAME,
};
use kmipkit_server_postgres::testing::{TestCatalogue, client};
use kmipkit_server_postgres::{PgStore, PostgresConfig};

/// What must never be read in an error or in a `Debug`.
const PASSWORD: &str = "hunter2-MARK";

/// Keeps every record the libraries log, at every level.
struct Records(Mutex<Vec<String>>);

static RECORDS: Records = Records(Mutex::new(Vec::new()));

impl log::Log for Records {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        let mut records = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        records.push(format!("{} {}", record.target(), record.args()));
    }

    fn flush(&self) {}
}

fn refused(outcome: Result<PgStore, StoreError>) -> StoreError {
    match outcome {
        Err(error) => error,
        Ok(_) => panic!("the catalogue opened"),
    }
}

#[test]
fn the_first_opening_makes_the_tables_and_the_next_changes_nothing() {
    let catalogue = TestCatalogue::new();
    drop(catalogue.open("software").expect("the first opening"));
    let tables = |client: &mut postgres::Client| -> Vec<String> {
        client
            .query(
                "SELECT tablename::text FROM pg_tables WHERE schemaname = current_schema() \
                 ORDER BY tablename",
                &[],
            )
            .expect("the tables")
            .iter()
            .map(|row| row.get(0))
            .collect()
    };
    let mut client = catalogue.client();
    let expected = [
        "attributes",
        "audit",
        "audit_chain",
        "changes",
        "counters",
        "journal",
        "key_facts",
        "meta",
        "names",
        "objects",
        "schema_migrations",
        "tenants",
        "tickets",
    ];
    assert_eq!(tables(&mut client), expected);
    let applied = |client: &mut postgres::Client| -> Vec<(i64, String, String)> {
        client
            .query(
                "SELECT version, name, applied_at::text FROM schema_migrations ORDER BY version",
                &[],
            )
            .expect("the changes")
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect()
    };
    let first = applied(&mut client);
    let names: Vec<_> = first
        .iter()
        .map(|change| (change.0, change.1.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            (1, "0001_catalogue"),
            (2, "0002_search"),
            (3, "0003_names"),
            (4, "0004_audit_user"),
            (5, "0005_audit_chain"),
            (6, "0006_compare"),
            (7, "0007_import"),
            (8, "0008_home"),
            (9, "0009_counters"),
            (10, "0010_audit_door"),
            (11, "0011_tickets"),
            (12, "0012_changes"),
            (13, "0013_backend"),
            (14, "0014_journal_key"),
            (15, "0015_tenants"),
            (16, "0016_names_to_look_in"),
            (17, "0017_key_facts"),
        ]
    );

    drop(catalogue.open("software").expect("the second opening"));
    assert_eq!(tables(&mut client), expected);
    assert_eq!(applied(&mut client), first);
}

/// What the last schema change fills is what the store writes: whatever the capitals, of
/// names that are several, that repeat a letter it uses, that are longer than it keeps.
#[test]
fn the_names_to_look_in_are_filled_as_the_store_writes_them() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("the opening");
    let long = "\u{d1}".repeat(70_000);
    let mut transaction = store.begin().expect("begin");
    for (id, names) in [
        ("none", Vec::<&str>::new()),
        (
            "one",
            vec!["\u{d1}and\u{da} \u{130}ST \u{df}\u{1e9e} \u{3a3}"],
        ),
        ("two", vec!["B", "a\u{1f}C"]),
        ("long", vec!["First", &long]),
    ] {
        let name = |name: &&str| Attribute {
            name: UNIQUE_NAME.to_owned(),
            value: Vec::new(),
            key: SearchKey::Text((*name).to_owned()),
        };
        let object = Object {
            id: ObjectId(id.to_owned()),
            object_type: Enumerated::Known(ObjectType::SymmetricKey),
            state: Enumerated::Known(State::Active),
            owner: "alice".to_owned(),
            key: None,
            class: None,
            format: None,
            public: None,
            label: None,
            attributes: names.iter().map(name).collect(),
        };
        let added = transaction.insert_object("default", &object);
        added.expect("added");
        // And when it is written again.
        let again = transaction.replace_object("default", 1, &object);
        again.expect("changed");
    }
    transaction.commit().expect("saved");
    let mut client = catalogue.client();
    let mut names = || -> Vec<(String, Option<String>)> {
        let all = "SELECT id, names_lower FROM objects ORDER BY seq";
        let all = client.query(all, &[]).expect("the names");
        all.iter().map(|row| (row.get(0), row.get(1))).collect()
    };
    let written = names();
    assert_eq!(written[0].1, None);
    assert_eq!(written[2].1.as_deref(), Some("b\u{1f}a\u{1f}c"));
    let long = written[3].1.as_deref().expect("its names");
    assert_eq!(long.chars().count(), 65_536);
    let change = include_str!("../migrations/0016_names_to_look_in.sql");
    let before = "ALTER TABLE objects DROP COLUMN names_lower";
    let mut again = catalogue.client();
    again.batch_execute(before).expect("as it was");
    again.batch_execute(change).expect("the change");
    assert_eq!(names(), written);
}

/// The third schema change, on a catalogue that already has objects: of
/// two with one name, which no server before it refused, the older keeps
/// the name, and a destroyed object keeps none.
#[test]
fn the_names_a_catalogue_already_has_are_of_the_older_object() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("the opening");
    let object = |id: &str, name: &str, state| Object {
        id: ObjectId(id.to_owned()),
        object_type: Enumerated::Known(ObjectType::SymmetricKey),
        state: Enumerated::Known(state),
        owner: "alice".to_owned(),
        key: None,
        class: None,
        format: None,
        public: None,
        label: None,
        attributes: vec![Attribute {
            name: UNIQUE_NAME.to_owned(),
            value: name.as_bytes().to_vec(),
            key: SearchKey::Text(name.to_owned()),
        }],
    };
    let mut transaction = store.begin().expect("begin");
    for (id, name, state) in [
        ("older", "one", State::Active),
        ("newer", "two", State::PreActive),
        ("gone", "three", State::Destroyed),
    ] {
        let object = object(id, name, state);
        transaction
            .insert_object("default", &object)
            .expect("added");
    }
    transaction.commit().expect("saved");

    // As a catalogue of before the change had them.
    let mut client = catalogue.client();
    let before = "UPDATE attributes SET text_key = 'shared' WHERE object_id <> 'gone'; \
                  DELETE FROM names";
    client.batch_execute(before).expect("as it was");
    let change = include_str!("../migrations/0003_names.sql");
    let fill = &change[change.find("INSERT INTO names").expect("the statement")..];
    client
        .batch_execute(fill)
        .expect("the names of the catalogue");
    let names = client
        .query("SELECT object_id FROM names", &[])
        .expect("the names");
    let of: Vec<String> = names.iter().map(|row| row.get(0)).collect();
    assert_eq!(of, ["older"]);
}

/// A catalogue of the first schema, with objects in it, opened by this
/// program: the changes that follow are made on what is there, and what is
/// there goes on being changed.
#[test]
fn a_catalogue_of_the_first_schema_is_brought_up_to_date_with_its_objects() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("the opening");
    let row = |name: &str, key: SearchKey| Attribute {
        name: name.to_owned(),
        value: name.as_bytes().to_vec(),
        key,
    };
    let object = |id: &str| Object {
        id: ObjectId(id.to_owned()),
        object_type: Enumerated::Known(ObjectType::SymmetricKey),
        state: Enumerated::Known(State::PreActive),
        owner: "alice".to_owned(),
        key: None,
        class: None,
        format: None,
        public: None,
        label: None,
        attributes: vec![
            row(UNIQUE_NAME, SearchKey::Text(id.to_owned())),
            row("Cryptographic Usage Mask", SearchKey::Number(12)),
            row("Activation Date", SearchKey::Number(50)),
        ],
    };
    let mut transaction = store.begin().expect("begin");
    for id in ["older", "newer"] {
        transaction
            .insert_object("default", &object(id))
            .expect("added");
    }
    transaction.commit().expect("saved");
    drop(store);
    let mut client = catalogue.client();
    client
        .batch_execute(THE_VERSION_BEFORE)
        .expect("one identifier, one object");
    let first = "UPDATE attributes SET text_key = 'shared' WHERE name = 'Name'; \
                 ALTER TABLE audit DROP COLUMN user_name, DROP COLUMN door; \
                 DROP TABLE names; DROP INDEX objects_by_owner, objects_by_reference; \
                 DROP STATISTICS attributes_numbers, attributes_texts; \
                 ALTER TABLE objects DROP COLUMN activation_date, \
                 DROP COLUMN deactivation_date, DROP COLUMN protect_stop_date, \
                 DROP COLUMN usage_mask, DROP COLUMN key_label; \
                 ALTER TABLE journal DROP COLUMN key_label, DROP COLUMN key_ref; \
                 DROP TABLE audit_chain; ALTER TABLE audit DROP COLUMN line_hash, \
                 DROP COLUMN place, DROP COLUMN hash; \
                 ALTER TABLE meta DROP COLUMN home, DROP COLUMN backend; DROP TABLE counters; DROP TABLE tickets; DROP TABLE changes; \
                 DELETE FROM schema_migrations WHERE version > 1; \
                 INSERT INTO audit (tenant, request, operation, object_id, outcome) \
                 SELECT 'default', decode(repeat('0a', 16), 'hex'), done.* FROM (VALUES \
                     ('Signature Verify', 'older', 'success'), \
                     ('Signature Verify', 'older', 'success (Deactivated key)'), \
                     ('Encrypt', 'older', 'failed: PermissionDenied'), \
                     ('Encrypt', 'gone', 'success'), ('Get', 'older', 'success')) AS done";
    client.batch_execute(first).expect("the first schema");

    let store = catalogue.open("software").expect("brought up to date");
    let changes: i64 = client
        .query_one("SELECT count(*) FROM schema_migrations", &[])
        .expect("the changes")
        .get(0);
    assert_eq!(changes, 17);
    let filled = client
        .query("SELECT usage_mask, activation_date FROM objects", &[])
        .expect("the columns");
    for row in &filled {
        assert_eq!((row.get(0), row.get(1)), (Some(12_i64), Some(50_i64)));
    }
    // PostgreSQL knows what texts there are, with nobody to tell it to look.
    let known = "SELECT count(*) FROM pg_stats \
                 WHERE schemaname = current_schema() AND tablename = 'attributes_by_text'";
    let known: i64 = client.query_one(known, &[]).expect("known").get(0);
    assert_eq!(known, 1);
    // The uses there were are those of the audit trail.
    let mut transaction = store.begin().expect("begin");
    let older = ObjectId("older".to_owned());
    let counted = transaction
        .counted("default", &older)
        .expect("the counters");
    assert_eq!(counted, [("Signature Verify Counter".to_owned(), 2)]);
    drop(transaction);
    // Both had the name. Either is changed in anything else, and the newer
    // has it for good when the older is no more.
    let change = |id: &str, state| {
        let mut transaction = store.begin().expect("begin");
        let id = ObjectId(id.to_owned());
        let stored = transaction.object("default", &id).expect("read").unwrap();
        let mut object = stored.object;
        object.state = Enumerated::Known(state);
        let changed = transaction.replace_object("default", stored.version, &object);
        changed.and_then(|()| transaction.commit())
    };
    let mut owner = || -> Vec<String> {
        let names = client.query("SELECT object_id FROM names", &[]);
        names.unwrap().iter().map(|row| row.get(0)).collect()
    };
    assert_eq!(change("newer", State::Active), Ok(()));
    assert_eq!(change("older", State::Active), Ok(()));
    assert_eq!(owner(), ["older"]);
    assert_eq!(change("older", State::Destroyed), Ok(()));
    assert_eq!(change("newer", State::Compromised), Ok(()));
    assert_eq!(owner(), ["newer"]);
}

#[test]
fn a_schema_newer_than_the_program_is_refused() {
    let catalogue = TestCatalogue::new();
    drop(catalogue.open("software").expect("the first opening"));
    let mut client = catalogue.client();
    client
        .execute(
            "INSERT INTO schema_migrations (version, name) VALUES (18, '0018_from_the_future')",
            &[],
        )
        .expect("a change this program does not know");
    assert_eq!(
        refused(catalogue.open("software")),
        StoreError::NewerSchema {
            catalogue: 18,
            program: 17
        }
    );
    // And it was not touched.
    let changes: i64 = client
        .query_one("SELECT count(*) FROM schema_migrations", &[])
        .expect("the changes")
        .get(0);
    assert_eq!(changes, 18);
}

#[test]
fn the_name_of_the_schema_never_reaches_a_statement_unchecked() {
    let catalogue = TestCatalogue::new();
    let mut config = catalogue.config().clone();
    config.schema = "x\"; DROP SCHEMA public CASCADE; --".to_owned();
    assert!(matches!(
        refused(PgStore::open(&config, "software")),
        StoreError::Invalid(_)
    ));
}

#[test]
fn the_password_is_in_no_error_and_in_no_log() {
    // From here on, for the whole program of these tests.
    log::set_logger(&RECORDS).expect("the only logger of these tests");
    log::set_max_level(log::LevelFilter::Trace);
    let catalogue = TestCatalogue::new();
    let good = catalogue.config();
    let says_nothing = |what: &str, error: StoreError| {
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("hunter2"), "{what}: {text}");
        }
    };

    // The server refuses the password.
    let mut wrong = good.clone();
    wrong.password = PASSWORD.into();
    assert!(!format!("{wrong:?}").contains("hunter2"));
    let error = refused(PgStore::open(&wrong, "software"));
    assert!(matches!(error, StoreError::Unavailable(_)), "{error}");
    says_nothing("a wrong password", error);

    // Nobody listens there.
    let mut nowhere = wrong.clone();
    nowhere.port = 1;
    nowhere.connect_timeout = Duration::from_secs(2);
    says_nothing(
        "a closed port",
        refused(PgStore::open(&nowhere, "software")),
    );

    // Settings that are refused before connecting.
    let mut bad_schema = wrong.clone();
    bad_schema.schema = "No".to_owned();
    says_nothing(
        "a bad schema",
        refused(PgStore::open(&bad_schema, "software")),
    );
    let mut no_ca = wrong.clone();
    no_ca.ca_file = Some("/nonexistent/ca.pem".into());
    says_nothing(
        "a CA file that is not there",
        refused(PgStore::open(&no_ca, "software")),
    );

    // A text that PostgreSQL refuses, in the middle of a transaction.
    let store = catalogue.open("software").expect("opening");
    let mut transaction = store.begin().expect("begin");
    let error = transaction
        .find_objects("default\0", &Search::default())
        .expect_err("a tenant no text of PostgreSQL holds");
    assert!(matches!(error, StoreError::Invalid(_)), "{error}");
    says_nothing("a failed statement", error);
    drop(transaction);
    store
        .begin()
        .and_then(|transaction| transaction.commit())
        .expect("a transaction with the right password");

    // Nor in what the libraries logged meanwhile, here and in the tests
    // that ran at the same time: not this one, and not the real one.
    let records = RECORDS.0.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(
        records.iter().any(|record| record.contains("FROM objects")),
        "the libraries logged nothing: this test reads nothing"
    );
    for record in records.iter() {
        assert!(!record.contains("hunter2"), "{record}");
        assert!(
            !record.contains(good.password.as_str()),
            "a record has the real password"
        );
    }
}

/// An error of PostgreSQL that nobody expected goes to the operator's log
/// with its code and its first line, not with the row it was about, which
/// the server adds as a detail.
#[test]
fn an_error_of_the_server_does_not_repeat_the_row() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("opening");
    catalogue
        .client()
        .batch_execute(
            "ALTER TABLE objects ADD CONSTRAINT refuses_all CHECK (state < 0); \
             INSERT INTO tenants (name) VALUES ('tenant-MARK')",
        )
        .expect("a table that refuses every object");
    let object = Object {
        id: ObjectId("id-MARK".to_owned()),
        object_type: Enumerated::Known(ObjectType::SymmetricKey),
        state: Enumerated::Known(State::Active),
        owner: "owner-MARK".to_owned(),
        key: Some(KeyRef(b"reference-MARK".to_vec())),
        class: None,
        format: None,
        public: Some(b"public-MARK".to_vec()),
        label: None,
        attributes: Vec::new(),
    };
    let mut transaction = store.begin().expect("begin");
    let error = transaction
        .insert_object("tenant-MARK", &object)
        .expect_err("the table refuses it");
    assert!(
        matches!(&error, StoreError::Unavailable(why) if why.contains("23514")),
        "{error}"
    );
    // The server writes binary values in hexadecimal.
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let values = [
        "id-MARK".to_owned(),
        "owner-MARK".to_owned(),
        "tenant-MARK".to_owned(),
        hex(b"reference-MARK"),
        hex(b"public-MARK"),
    ];
    for text in [error.to_string(), format!("{error:?}")] {
        for value in &values {
            assert!(!text.contains(value.as_str()), "{text}");
        }
    }
}

/// A server reached by name that has no TLS gets nothing in clear: not the
/// name of the user, not the database, not the password. It needs no
/// PostgreSQL: the server is a socket of this test.
#[test]
fn nothing_is_sent_in_clear_to_a_server_that_is_not_local() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("its address").port();
    let server = std::thread::spawn(move || {
        let (mut connection, _) = listener.accept().expect("the client");
        connection
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("a limit to the wait");
        // What a client that wants TLS sends first: eight bytes that ask
        // for it.
        let mut request = [0; 8];
        connection
            .read_exact(&mut request)
            .expect("the request for TLS");
        // "N": this server has none.
        connection.write_all(b"N").expect("the answer");
        let mut rest = Vec::new();
        let _ = connection.read_to_end(&mut rest);
        (request, rest)
    });
    let mut config = PostgresConfig::new("localhost", "kmipkit", "kmipkit", PASSWORD);
    config.port = port;
    config.connect_timeout = Duration::from_secs(5);
    let error = refused(PgStore::open(&config, "software"));
    assert!(matches!(error, StoreError::Unavailable(_)), "{error}");
    let (request, rest) = server.join().expect("the server of the test");
    // The request for TLS of the protocol: its length, 8, and its code,
    // 80877103.
    assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47]);
    assert!(rest.is_empty(), "the client went on without TLS: {rest:?}");
}

/// With the PostgreSQL of `scripts/test-postgres.sh`, which has TLS and a
/// certificate for the name `localhost`.
#[test]
fn a_server_that_is_not_local_is_reached_over_tls_and_checked() {
    let catalogue = TestCatalogue::new();
    let mut plain = catalogue.client();
    let tls: String = plain
        .query_one("SELECT current_setting('ssl')", &[])
        .expect("the setting")
        .get(0);
    assert_eq!(
        tls, "on",
        "the PostgreSQL of the tests has no TLS: start it with scripts/test-postgres.sh"
    );
    let encrypted = |client: &mut postgres::Client| -> bool {
        client
            .query_one(
                "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
                &[],
            )
            .expect("the state of the connection")
            .get(0)
    };
    // By its loopback address the server is local, and needs no TLS.
    assert!(!encrypted(&mut plain));

    // By a name it is not local, whatever the name resolves to. Its
    // certificate is signed by nobody the system knows: refused.
    let mut by_name = catalogue.config().clone();
    by_name.host = "localhost".to_owned();
    let error = refused(PgStore::open(&by_name, "software"));
    assert!(
        matches!(&error, StoreError::Unavailable(why) if why.contains("certificate")),
        "{error}"
    );

    // With its certificate as the authority, the connection is made, and
    // is encrypted.
    let certificate: String = plain
        .query_one("SELECT pg_read_file('server.crt')", &[])
        .expect("the certificate of the server")
        .get(0);
    let ca_file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{}.pem", catalogue.config().schema));
    std::fs::write(&ca_file, certificate).expect("writing the certificate");
    by_name.ca_file = Some(ca_file.clone());
    let store = PgStore::open(&by_name, "software").expect("opening over TLS");
    store
        .begin()
        .and_then(|transaction| transaction.commit())
        .expect("a transaction over TLS");
    assert!(encrypted(
        &mut client(&by_name).expect("connecting over TLS")
    ));

    // The certificate is for the name `localhost` and for nothing else:
    // not for the address, which asks for TLS because it has a CA file.
    by_name.host = "127.0.0.1".to_owned();
    let error = refused(PgStore::open(&by_name, "software"));
    assert!(
        matches!(&error, StoreError::Unavailable(why) if why.contains("certificate")),
        "{error}"
    );
    let _ = std::fs::remove_file(ca_file);
}

/// The last two schema changes are not there, as in the catalogue of a version
/// before this one.
const THE_VERSION_BEFORE: &str = "\
    DROP TABLE key_facts; DROP TABLE tenants; \
    ALTER TABLE objects ADD CONSTRAINT objects_id PRIMARY KEY (id); \
    ALTER TABLE attributes DROP CONSTRAINT attributes_position, \
        ADD CONSTRAINT attributes_position PRIMARY KEY (object_id, position); \
    DROP INDEX journal_one_open; \
    CREATE UNIQUE INDEX journal_one_open ON journal (object_id) WHERE phase = 'open'; \
    DROP INDEX attributes_by_text; \
    CREATE INDEX attributes_by_text ON attributes USING hash (text_key); \
    DROP STATISTICS attributes_texts; \
    CREATE STATISTICS attributes_texts (mcv) ON name, text_key FROM attributes; \
    ALTER TABLE changes DROP CONSTRAINT changes_one, \
        ADD CONSTRAINT changes_one PRIMARY KEY (tenant, xid, place); \
    ALTER TABLE objects DROP COLUMN names_lower; \
    DELETE FROM schema_migrations WHERE version >= 15";

fn changes(catalogue: &TestCatalogue) -> i64 {
    let count = "SELECT count(*) FROM schema_migrations";
    catalogue.client().query_one(count, &[]).unwrap().get(0)
}

/// A version with a change of the schema does not make it under nodes that are
/// running, and says how many there are. Once they stop, or while they do, it
/// does.
#[test]
fn the_schema_is_not_changed_under_the_nodes_that_run() {
    let catalogue = TestCatalogue::new();
    let nodes = [(); 2].map(|()| catalogue.open("software").expect("a node"));
    // More than one connection of a node is one node. Another catalogue has
    // its own.
    let _two = [nodes[0].begin().unwrap(), nodes[0].begin().unwrap()];
    let elsewhere = TestCatalogue::new();
    let _other = elsewhere.open("software").expect("another catalogue");
    catalogue
        .client()
        .batch_execute(THE_VERSION_BEFORE)
        .unwrap();
    let alive = refused(catalogue.open("software"));
    assert_eq!(alive, StoreError::NodesAlive(2));
    let said = alive.to_string();
    assert!(said.contains("2 other nodes") && said.contains("Stop all of them"));
    assert_eq!(changes(&catalogue), 14);
    drop(_two);

    // The last of them is stopping when the new one starts.
    let [first, last] = nodes;
    drop(first);
    let new = std::thread::scope(|scope| {
        let opening = scope.spawn(|| catalogue.open("software"));
        std::thread::sleep(Duration::from_millis(700));
        drop(last);
        opening.join().unwrap().expect("nobody is left")
    });
    assert_eq!(changes(&catalogue), 17);
    // And with no change to make, nodes start beside each other.
    let beside = catalogue.open("software").expect("one by one");
    for node in [&new, &beside] {
        node.begin().unwrap().commit().unwrap();
    }
}

#[test]
fn the_database_says_how_it_is() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("a node");
    let database = store.database().unwrap();
    let major = database.version.split('.').next().unwrap();
    assert!(major.parse::<u32>().unwrap() >= 18, "{database:?}");
    assert!(database.bytes > 1 << 20, "{database:?}");
    let (open, most) = database.connections;
    assert!(open >= 1 && most >= 1, "{database:?}");
    assert!(database.took < Duration::from_secs(10), "{database:?}");
}

#[test]
fn the_nodes_are_told_by_their_connections() {
    let (catalogue, elsewhere) = (TestCatalogue::new(), TestCatalogue::new());
    let first = catalogue.open("software").expect("a node");
    let second = catalogue.open("software").expect("a node");
    // Another catalogue of the same PostgreSQL has nodes of its own.
    let _other = elsewhere.open("software").expect("a node");
    // More than one connection of a node is one node, since the oldest.
    let two = [first.begin().unwrap(), first.begin().unwrap()];
    let nodes = second.nodes().unwrap();
    let ids: Vec<_> = nodes.iter().map(|node| node.id.clone()).collect();
    assert_eq!(ids, [first.node(), second.node()]);
    assert!(nodes[0].since <= nodes[1].since);
    for node in &nodes {
        assert_eq!(node.id.len(), 8);
        let address = node.address.as_deref();
        assert!(address.is_none_or(|address| address.parse::<IpAddr>().is_ok()));
        assert!(node.since.elapsed().unwrap_or_default() < Duration::from_secs(600));
    }
    drop(two);
    drop(first);
    // PostgreSQL knows it a moment later.
    let until = Instant::now() + Duration::from_secs(10);
    while second.nodes().unwrap().len() > 1 {
        assert!(Instant::now() < until, "a node that ended is still there");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A node that lost the database for a moment, while a newer version changed
/// the schema, does not come back: not after the change, and not in the middle
/// of it.
#[test]
fn a_node_does_not_come_back_to_a_schema_it_does_not_know() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("a node");
    store.begin().unwrap().commit().unwrap();
    end_connections(&catalogue);

    let mut newer = catalogue.client();
    let locked: bool = newer
        .query_one(
            "SELECT pg_try_advisory_lock(x'4b4d4950'::int4, \
                current_schema()::regnamespace::oid::int4)",
            &[],
        )
        .unwrap()
        .get(0);
    assert!(locked, "the node is not taken for alive");
    let refusal = std::thread::scope(|scope| {
        let back = scope.spawn(|| store.begin().map(drop));
        std::thread::sleep(Duration::from_millis(500));
        assert!(!back.is_finished(), "it waits for the change");
        newer
            .batch_execute("INSERT INTO schema_migrations (version, name) VALUES (18, '0018_next')")
            .unwrap();
        drop(newer);
        back.join().unwrap()
    });
    let newer = StoreError::NewerSchema {
        catalogue: 18,
        program: 17,
    };
    assert_eq!(refusal, Err(newer.clone()));
    assert_eq!(store.begin_in_turn().map(drop), Err(newer));
}

/// PostgreSQL asks whether the other end is there, and does not wait for hours
/// for a machine that is gone, with what it had locked.
#[test]
fn a_machine_that_vanishes_is_missed_in_less_than_a_minute() {
    let catalogue = TestCatalogue::new();
    let mut client = catalogue.client();
    let mut seconds = |name: &str| -> i32 {
        let sql = format!("SELECT current_setting('tcp_keepalives_{name}')::integer");
        client.query_one(&sql, &[]).unwrap().get(0)
    };
    let (idle, interval, count) = (seconds("idle"), seconds("interval"), seconds("count"));
    assert_eq!(idle + interval * count, 40);
}

/// Ends the connections of the store of this catalogue, as a restart of
/// the database would, and waits until they are gone.
fn end_connections(catalogue: &TestCatalogue) {
    let mut client = catalogue.client();
    let name = format!("kmipkit-server/{}", catalogue.config().schema);
    let others = "FROM pg_stat_activity WHERE application_name = $1 AND pid <> pg_backend_pid()";
    client
        .query(
            &format!("SELECT pg_terminate_backend(pid) {others}"),
            &[&name],
        )
        .expect("ending the connections");
    for _ in 0..100 {
        let left: i64 = client
            .query_one(&format!("SELECT count(*) {others}"), &[&name])
            .expect("counting the connections")
            .get(0);
        if left == 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the connections did not end");
}

#[test]
fn a_connection_that_died_is_replaced() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("opening");
    let works = || {
        store
            .begin()
            .and_then(|transaction| transaction.commit())
            .expect("a transaction on a new connection");
    };

    // While nobody used it.
    end_connections(&catalogue);
    works();

    // In the middle of a transaction: that one fails, saying so and not
    // more, and the next one works.
    let mut transaction = store.begin().expect("begin");
    end_connections(&catalogue);
    let error = transaction
        .find_objects("default", &Search::default())
        .expect_err("the connection is gone");
    assert!(matches!(error, StoreError::Unavailable(_)), "{error}");
    assert_eq!(transaction.commit(), Err(StoreError::Aborted));
    works();
}

/// A statement that takes too long is cancelled, and nothing of its change is
/// saved. The commit and the changes of the schema are not.
#[test]
fn a_statement_has_a_limit_and_a_commit_has_none() {
    let catalogue = TestCatalogue::new();
    let mut config = catalogue.config().clone();
    config.statement_timeout = Duration::from_millis(200);

    // Another server is at the schema, for longer than that.
    let mut other = catalogue.client();
    other
        .batch_execute("SELECT pg_advisory_lock(x'004b4d49504b6974'::bigint)")
        .unwrap();
    let store = std::thread::scope(|scope| {
        let opening = scope.spawn(|| PgStore::open(&config, "software"));
        std::thread::sleep(Duration::from_millis(600));
        assert!(!opening.is_finished(), "it waits for the other one");
        drop(other);
        opening.join().unwrap().expect("it opens")
    });

    // The row of the first is waited for, and only so long.
    let (object, hour) = (ObjectId("one".to_owned()), Duration::from_secs(3600));
    let mut first = store.begin().unwrap();
    let kind = JournalKind::Create;
    first
        .journal_open("default", &object, None, kind, hour)
        .unwrap();
    for _ in 0..2 {
        let mut second = store.begin().unwrap();
        let elsewhere = ObjectId("two".to_owned());
        second
            .journal_open("default", &elsewhere, None, kind, hour)
            .unwrap();
        let waited = second.journal_open("default", &object, None, kind, hour);
        assert!(
            matches!(&waited, Err(StoreError::Unavailable(why)) if why.contains("57014")),
            "{waited:?}"
        );
        assert_eq!(second.commit(), Err(StoreError::Aborted));
        let mut look = store.begin().unwrap();
        let row = look.journal_open_on("default", &elsewhere).unwrap();
        assert!(row.is_none(), "nothing of it was saved");
    }

    // A commit that takes longer than a statement may. PostgreSQL sees to it:
    // one that waited for a standby and was cancelled would say it is saved.
    drop(first);
    catalogue
        .client()
        .batch_execute(
            "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN PERFORM pg_sleep(0.6); RETURN NULL; END $$; \
             CREATE CONSTRAINT TRIGGER slow AFTER INSERT ON journal \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow()",
        )
        .unwrap();
    let mut slow = store.begin().unwrap();
    slow.journal_open("default", &object, None, kind, hour)
        .unwrap();
    slow.commit().unwrap();
    let mut look = store.begin().unwrap();
    assert!(look.journal_open_on("default", &object).unwrap().is_some());
}

/// The place the catalogue says it is in.
fn say_home(catalogue: &TestCatalogue, change: &str) {
    let change = format!("UPDATE meta SET home = {change}");
    let changed = catalogue.client().batch_execute(&change);
    changed.expect("the place is written");
}

fn accept(store: &PgStore) {
    let mut transaction = store.begin().expect("a transaction");
    transaction.accept_restored("a note").expect("accepted");
    transaction.commit().expect("saved");
}

#[test]
fn a_catalogue_restored_from_a_copy_says_so_until_it_is_accepted() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("open");
    let copy = catalogue.copy();
    // To make a copy changes nothing.
    assert_eq!(store.restored(), Ok(None));

    let other = catalogue.elsewhere();
    other.restore(&copy);
    let restored = other.open("software").expect("a copy opens");
    let why = restored.restored().expect("read").expect("restored");
    assert!(why.contains("another place"), "{why}");
    drop(restored);
    let restored = other.open("software").expect("and again");
    assert!(restored.restored().expect("read").is_some(), "still");
    accept(&restored);
    assert_eq!(restored.restored(), Ok(None));
    assert_eq!(store.restored(), Ok(None), "the first one is where it was");

    // In the place of the one that was lost.
    drop(store);
    catalogue.restore(&copy);
    let store = catalogue.open("software").expect("a copy opens");
    assert!(store.restored().expect("read").is_some());
    accept(&store);
    assert_eq!(store.restored(), Ok(None));

    // What nothing shows, somebody says.
    store.mark_restored().expect("marked");
    let why = store.restored().expect("read").expect("restored");
    assert!(why.contains("said so"), "{why}");
}

/// Going back to a point in time changes the timeline, and nothing else.
#[test]
fn a_new_timeline_is_a_restore_unless_the_operator_says_otherwise() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("open");
    say_home(&catalogue, "regexp_replace(home, '[^/]*$', 'FFFFFFFF')");
    let why = store.restored().expect("read").expect("restored");
    assert!(why.contains("and it was on FFFFFFFF"), "{why}");
    let mut config = catalogue.config().clone();
    config.new_timeline_is_a_restore = false;
    let store = PgStore::open(&config, "software").expect("open");
    assert_eq!(store.restored(), Ok(None));
    // Another database is one all the same.
    say_home(&catalogue, "'1/' || home");
    assert!(store.restored().expect("read").is_some());
}

#[test]
fn a_catalogue_from_before_it_knew_its_place_is_taken_to_be_in_it() {
    let catalogue = TestCatalogue::new();
    drop(catalogue.open("software").expect("open"));
    say_home(&catalogue, "NULL");
    let store = catalogue.open("software").expect("open");
    assert_eq!(store.restored(), Ok(None));
}

/// The power goes while a copy is restored. As the documentation says to do
/// it, nothing is left; done in another way, what is left does not open.
#[test]
fn a_restore_that_is_cut_leaves_nothing_or_what_does_not_open() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("open");
    let mut transaction = store.begin().expect("a transaction");
    // It weighs more than the rest of the copy, however it is compressed.
    let state = RandomState::new();
    let weighs = (0..20_000_u32).flat_map(|number| state.hash_one(number).to_be_bytes());
    let object = Object {
        id: ObjectId("a".to_owned()),
        object_type: Enumerated::Known(ObjectType::SymmetricKey),
        state: Enumerated::Known(State::PreActive),
        owner: "lab".to_owned(),
        key: Some(KeyRef(vec![1])),
        class: None,
        format: None,
        public: Some(weighs.collect()),
        label: None,
        attributes: Vec::new(),
    };
    transaction
        .insert_object("default", &object)
        .expect("added");
    transaction.commit().expect("saved");
    let copy = catalogue.copy();
    let other = catalogue.elsewhere();
    let is_there = || {
        let sql = "SELECT 1 FROM pg_namespace WHERE nspname = $1";
        let rows = other.client().query(sql, &[&catalogue.config().schema]);
        !rows.expect("the schemas").is_empty()
    };

    // The list of what is in a copy is at its start.
    let mut cut_in_the_rows = 0;
    for parts in 1..=9 {
        let half = &copy[..copy.len() * parts / 10];
        let whole = ["--single-transaction", "--exit-on-error"];
        assert!(!other.restores(half, &whole), "{parts}: it is said");
        assert!(!is_there(), "{parts}: nothing is left");
        assert!(!other.restores(half, &["--exit-on-error"]), "{parts}");
        if is_there() {
            cut_in_the_rows += 1;
            refused(other.open("software"));
            other.lose();
        }
    }
    assert!(cut_in_the_rows > 0);
    // Every row is there, and none of the keys of the tables.
    let rows = ["--section=pre-data", "--section=data"];
    assert!(other.restores(&copy, &rows));
    let error = refused(other.open("software")).to_string();
    assert!(error.contains("did not get to its end"), "{error}");
    other.restore(&copy);
    let store = other.open("software").expect("whole, it opens");
    let mut transaction = store.begin().expect("a transaction");
    let found = transaction.object("default", &object.id).expect("read");
    assert_eq!(found.expect("it is there").object, object);
}

/// The number of a transaction is of the whole PostgreSQL: one that goes on in
/// another database of it delays what a listener is told, and loses nothing.
#[test]
fn a_long_transaction_of_another_database_delays_who_listens() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("the catalogue");
    let place = || store.changes((0, 0), 0).expect("the place").until;
    let mut config = catalogue.config().clone();
    assert_ne!(config.database, "postgres");
    config.database = "postgres".to_owned();
    let mut elsewhere = client(&config).expect("another database");
    let mut long = elsewhere.transaction().expect("begin");
    let number = long.query_one("SELECT pg_current_xact_id()::text", &[]);
    let number: String = number.expect("a number").get(0);
    let number: u64 = number.parse().expect("a number");
    // Others go on meanwhile.
    drop(catalogue.open("software").expect("again"));
    assert!(place().0 <= number);
    long.rollback().expect("over");
    // Once those of the other tests that began before it end too.
    let until = Instant::now() + Duration::from_secs(60);
    while place().0 <= number {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The line that says that another backend was accepted.
fn accepted(was: &str) -> AuditLine {
    kmipkit_server_core::core::backend_accepted(was, "south")
}

fn lines_of_the_configuration(catalogue: &TestCatalogue) -> Vec<String> {
    let lines = "SELECT outcome FROM audit WHERE operation = 'Configuration' ORDER BY seq";
    let lines = catalogue.client().query(lines, &[]).unwrap();
    lines.iter().map(|line| line.get(0)).collect()
}

/// A catalogue is of the first backend that says which one it is, and of
/// another only when whoever runs the server accepts it, which the audit trail
/// says.
#[test]
fn a_catalogue_knows_which_backend_its_keys_are_in() {
    let catalogue = TestCatalogue::new();
    let store = PgStore::open(catalogue.config(), "software").unwrap();
    assert_eq!(store.backend().unwrap(), None);
    assert_eq!(store.in_backend("default", "north", None).unwrap(), None);
    assert_eq!(store.in_backend("default", "north", None).unwrap(), None);
    let Err(StoreError::WrongBackend { catalogue: of, now }) =
        store.in_backend("default", "south", None)
    else {
        panic!("another backend was taken");
    };
    assert_eq!((&*of, &*now), ("north", "south"));
    // The refusal changed nothing, and another server sees the same.
    drop(store);
    let another = PgStore::open(catalogue.config(), "software").unwrap();
    assert_eq!(another.backend().unwrap().as_deref(), Some("north"));
    assert_eq!(lines_of_the_configuration(&catalogue), [""; 0]);
    let was = another.in_backend("default", "south", Some(&accepted));
    assert_eq!(was.unwrap().as_deref(), Some("north"));
    let again = another.in_backend("default", "south", Some(&accepted));
    assert_eq!(again.unwrap(), None);
    assert_eq!(
        lines_of_the_configuration(&catalogue),
        [r#"the keys are in the backend "south" now, and were in "north""#]
    );
    assert!(another.in_backend("default", "north", None).is_err());
    assert!(another.in_backend("default", "", Some(&accepted)).is_err());
}

/// A node with an old file does not take the catalogue from one that is running.
/// While it goes the new one waits, and then the other backend is accepted.
#[test]
fn another_backend_is_not_accepted_under_a_node_that_runs() {
    let catalogue = TestCatalogue::new();
    let open = || PgStore::open(catalogue.config(), "software").unwrap();
    let running = open();
    running.in_backend("default", "north", None).unwrap();
    let other = open();
    let refused = other.in_backend("default", "south", Some(&accepted));
    let refused = refused.unwrap_err();
    assert!(
        matches!(&refused, StoreError::BackendInUse { nodes: 1, .. }),
        "{refused}"
    );
    let said = refused.to_string();
    assert!(said.contains("1 other nodes") && said.contains("stop all of them"));
    // Nothing was changed, and the same backend is no change.
    assert_eq!(running.backend().unwrap().as_deref(), Some("north"));
    assert_eq!(lines_of_the_configuration(&catalogue), [""; 0]);
    other
        .in_backend("default", "north", Some(&accepted))
        .unwrap();

    std::thread::scope(|scope| {
        let accepts = scope.spawn(|| other.in_backend("default", "south", Some(&accepted)));
        std::thread::sleep(Duration::from_millis(700));
        drop(running);
        let was = accepts.join().unwrap().unwrap();
        assert_eq!(was.as_deref(), Some("north"), "nobody is left");
    });
    drop(other);

    // Two that start at once with two backends: never both.
    let (one, two) = (open(), open());
    let north = |was: &str| kmipkit_server_core::core::backend_accepted(was, "north");
    let (moved, stayed) = std::thread::scope(|scope| {
        let moves = scope.spawn(|| one.in_backend("default", "north", Some(&north)));
        let stays = scope.spawn(|| two.in_backend("default", "south", None));
        (moves.join().unwrap(), stays.join().unwrap())
    });
    assert!(matches!(moved, Err(StoreError::BackendInUse { .. })));
    assert_eq!(stayed.unwrap(), None);
}
