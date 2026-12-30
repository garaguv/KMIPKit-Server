//! The chain of the audit trail on PostgreSQL, against somebody who writes
//! in the tables, and on a catalogue that had lines before there was one.

use kmipkit_server_core::store::chain::{AuditKey, Unverified, verify};
use kmipkit_server_core::store::{AuditLine, ObjectId, RequestId, Store, StoreError};
use kmipkit_server_postgres::testing::TestCatalogue;
use kmipkit_server_postgres::{PgStore, PostgresConfig};

fn write(store: &PgStore, count: u8) {
    let line = |number| AuditLine {
        request: RequestId([number; 16]),
        client: Some("lab".to_owned()),
        user: (number % 2 == 0).then(|| "ana".to_owned()),
        door: (number % 2 == 0).then(|| "https json".to_owned()),
        operation: "Create".to_owned(),
        object: Some(ObjectId(format!("object {number}"))),
        outcome: Some("success".to_owned()),
    };
    let lines: Vec<_> = (1..=count).map(line).collect();
    let mut transaction = store.begin().unwrap();
    transaction.audit("default", &lines).unwrap();
    transaction.commit().unwrap();
}

fn key(digits: &str) -> AuditKey {
    AuditKey::from_hex(&digits.repeat(32)).unwrap()
}

fn with_key(catalogue: &TestCatalogue, key: &AuditKey) -> PostgresConfig {
    let mut config = catalogue.config().clone();
    config.audit_key = key.clone();
    config
}

/// Every change somebody can make to the lines is found, at the first line
/// that does not fit, and for what it is. Ten lines, chained in two times.
#[test]
fn whoever_writes_in_the_table_is_found() {
    // Constraints stop honest programs, and not who owns the table.
    let open = "DROP INDEX audit_place; ALTER TABLE audit DROP CONSTRAINT audit_chained; \
                ALTER TABLE audit ALTER COLUMN seq DROP IDENTITY; ";
    let copy = "INSERT INTO audit (seq, at, tenant, request, operation, line_hash, place, hash) \
                OVERRIDING SYSTEM VALUE \
                SELECT 100, at, tenant, request, operation, line_hash";
    let changed = "was changed";
    let mut tampered: Vec<(String, &str, &str)> = [
        "at = at + interval '1 microsecond'",
        "tenant = 'other'",
        "request = decode(repeat('ff', 16), 'hex')",
        "client = NULL",
        "client = ''",
        "user_name = 'eve'",
        "user_name = NULL",
        "door = 'tls ttlv'",
        "door = NULL",
        "operation = 'Destroy'",
        "object_id = 'object 5'",
        "outcome = NULL",
        "seq = 100",
        "line_hash = decode(repeat('ff', 32), 'hex')",
    ]
    .into_iter()
    .map(|field| {
        let statement = format!("UPDATE audit SET {field} WHERE place = 4");
        (statement, "line 4 ", changed)
    })
    .collect();
    let others = [
        (
            "UPDATE audit SET hash = decode(repeat('ff', 32), 'hex') WHERE place = 4".to_owned(),
            "line 4 ",
            "out of order",
        ),
        // One taken out of the middle, and the first.
        (
            "DELETE FROM audit WHERE place = 4".to_owned(),
            "line 4 ",
            "is missing",
        ),
        (
            "DELETE FROM audit WHERE place = 1".to_owned(),
            "line 1 ",
            "is missing",
        ),
        // And the rest numbered again, to hide it.
        (
            "DELETE FROM audit WHERE place = 4; \
             UPDATE audit SET place = place - 1 WHERE place > 4; \
             UPDATE audit_chain SET place = 9"
                .to_owned(),
            "line 4 ",
            "out of order",
        ),
        // The end.
        (
            "DELETE FROM audit WHERE place > 7".to_owned(),
            "line 8 ",
            "is missing, and all after it",
        ),
        // Two that change places.
        (
            "UPDATE audit SET place = 9 - place WHERE place IN (4, 5)".to_owned(),
            "line 4 ",
            "out of order",
        ),
        // One put in, at a place that is taken and at the end.
        (
            format!("{copy}, place, hash FROM audit WHERE place = 4"),
            "line 4 ",
            "is repeated",
        ),
        (
            format!("{copy}, 11, hash FROM audit WHERE place = 10"),
            "line 11 ",
            changed,
        ),
        // The end of the chain says another thing.
        (
            "UPDATE audit_chain SET hash = decode(repeat('ff', 32), 'hex')".to_owned(),
            "line 10 ",
            "is not the one the server ended the chain with",
        ),
    ];
    tampered.extend(others);
    for key in [AuditKey::default(), key("0b")] {
        for (statement, line, why) in &tampered {
            let catalogue = TestCatalogue::new();
            let store = PgStore::open(&with_key(&catalogue, &key), "software").unwrap();
            for _ in 0..2 {
                write(&store, 5);
                assert_eq!(store.chain_audit(100), Ok(5));
            }
            assert_eq!(verify(&store, &key).unwrap().place, 10);
            let mut client = catalogue.client();
            client.batch_execute(&format!("{open}{statement}")).unwrap();
            match verify(&store, &key) {
                Err(Unverified::Broken(said)) => {
                    assert!(
                        said.starts_with(line) && said.contains(why),
                        "{statement}: {said}"
                    );
                }
                other => panic!("{statement}: {other:?}"),
            }
        }
    }
}

/// A line that no server wrote, left for the server to chain: with a key,
/// it cannot have the right hash. It takes its place, and it is found.
#[test]
fn a_line_the_server_did_not_write_is_chained_and_found() {
    let (catalogue, key) = (TestCatalogue::new(), key("0b"));
    let store = PgStore::open(&with_key(&catalogue, &key), "software").unwrap();
    write(&store, 2);
    let forged = "INSERT INTO audit (tenant, request, operation, line_hash) \
                  SELECT tenant, request, operation, line_hash FROM audit WHERE seq = 1";
    catalogue.client().batch_execute(forged).unwrap();
    write(&store, 1);
    assert_eq!(store.chain_audit(100), Ok(4));
    let Err(Unverified::Broken(why)) = verify(&store, &key) else {
        panic!("it was not found");
    };
    assert!(why.starts_with("line 3 was changed"), "{why}");
}

/// A catalogue keeps the key it began with: with another, or without it,
/// it neither opens nor is checked.
#[test]
fn a_chain_is_of_one_key() {
    let (none, one, other) = (AuditKey::default(), key("0b"), key("0c"));
    for (first, others) in [(&none, [&one, &other]), (&one, [&none, &other])] {
        let catalogue = TestCatalogue::new();
        let store = PgStore::open(&with_key(&catalogue, first), "software").unwrap();
        write(&store, 1);
        store.chain_audit(100).unwrap();
        for wrong in others {
            let config = with_key(&catalogue, wrong);
            for opened in [PgStore::open(&config, "software"), PgStore::look(&config)] {
                let Err(StoreError::Invalid(why)) = opened else {
                    panic!("it opened");
                };
                assert!(why.starts_with("the key of the audit trail"), "{why}");
            }
        }
        let looked = PgStore::look(&with_key(&catalogue, first)).unwrap();
        assert_eq!(verify(&looked, first).unwrap().place, 1);
    }
}

/// The lines of a catalogue from before the chain enter it, in their order,
/// more of them than are read at once. And who only looks at a catalogue
/// does not change its schema.
#[test]
fn the_lines_of_before_enter_the_chain() {
    for key in [AuditKey::default(), key("0b")] {
        let catalogue = TestCatalogue::new();
        let config = with_key(&catalogue, &key);
        let store = PgStore::open(&config, "software").unwrap();
        write(&store, 3);
        drop(store);
        let mut client = catalogue.client();
        let before = "DROP TABLE key_facts; DROP TABLE tenants; ALTER TABLE objects ADD CONSTRAINT objects_id PRIMARY KEY (id); \
                      ALTER TABLE meta DROP COLUMN home, DROP COLUMN backend; DROP TABLE counters; DROP TABLE tickets; DROP TABLE changes; \
                      DROP TABLE audit_chain; ALTER TABLE audit DROP COLUMN line_hash, \
                      DROP COLUMN place, DROP COLUMN hash, DROP COLUMN door; \
                      DROP INDEX objects_by_reference; \
                      ALTER TABLE objects DROP COLUMN key_label, DROP COLUMN names_lower; \
                      ALTER TABLE journal DROP COLUMN key_label, DROP COLUMN key_ref; \
                      DELETE FROM schema_migrations WHERE version >= 5; \
                      INSERT INTO audit (tenant, request, operation) \
                      SELECT 'default', decode(repeat('0a', 16), 'hex'), 'Get' \
                      FROM generate_series(1, 2500)";
        client.batch_execute(before).unwrap();

        let Err(StoreError::Invalid(why)) = PgStore::look(&config) else {
            panic!("it is not this program's yet");
        };
        assert!(why.contains("lacks 13 schema changes"), "{why}");

        let store = PgStore::open(&config, "software").unwrap();
        assert_eq!(store.audit_head().unwrap().waiting, 2503);
        write(&store, 1);
        while store.chain_audit(1000).unwrap() > 0 {}
        assert_eq!(verify(&store, &key).unwrap().place, 2504);
        let first = &store.audit_chained((0, 0), 1).unwrap()[0];
        assert_eq!(
            first.audited.line.object,
            Some(ObjectId("object 1".to_owned()))
        );

        // A server from before cannot write a line without its hash.
        let old = "INSERT INTO audit (tenant, request, operation) \
                   VALUES ('default', decode(repeat('0a', 16), 'hex'), 'Get')";
        assert!(client.batch_execute(old).is_err());
    }
}

/// Who checks the chain needs to read, and nothing else.
#[test]
fn a_role_that_only_reads_is_enough_to_check() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").unwrap();
    write(&store, 1);
    store.chain_audit(100).unwrap();
    let (schema, mut client) = (&catalogue.config().schema, catalogue.client());
    let role = format!("{schema}_auditor");
    let made = format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'only-reads'; \
         GRANT USAGE ON SCHEMA {schema} TO {role}; \
         GRANT SELECT ON audit, audit_chain, schema_migrations TO {role}"
    );
    client.batch_execute(&made).unwrap();
    let mut config = catalogue.config().clone();
    config.user = role.clone();
    config.password = "only-reads".to_owned().into();
    let checked = PgStore::look(&config).map(|store| {
        let refused = store.chain_audit(1).is_err();
        (verify(&store, &AuditKey::default()), refused)
    });
    let gone = format!("DROP OWNED BY {role}; DROP ROLE {role}");
    client.batch_execute(&gone).unwrap();
    let (verified, refused) = checked.unwrap();
    assert_eq!(verified.unwrap().place, 1);
    assert!(refused);
}
