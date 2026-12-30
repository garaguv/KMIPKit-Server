//! What happens when a catalogue is opened: the checks of the server, the
//! schema changes, and the plugin the catalogue belongs to
//! (docs/decisions/0011-how-the-schema-changes.md).

use std::time::{Duration, Instant};

use kmipkit_server_core::store::StoreError;
use kmipkit_server_core::store::chain::AuditKey;
use postgres::Client;

use crate::chain;
use crate::config::unavailable;
use crate::sql;

/// The schema changes, in order. The number of each is its place in this
/// list, from 1, and the start of its name. One that has been released is
/// never edited or removed: what changes next is a new file.
const CHANGES: &[(&str, &str)] = &[
    (
        "0001_catalogue",
        include_str!("../migrations/0001_catalogue.sql"),
    ),
    ("0002_search", include_str!("../migrations/0002_search.sql")),
    ("0003_names", include_str!("../migrations/0003_names.sql")),
    (
        "0004_audit_user",
        include_str!("../migrations/0004_audit_user.sql"),
    ),
    (CHAIN, include_str!("../migrations/0005_audit_chain.sql")),
    (
        "0006_compare",
        include_str!("../migrations/0006_compare.sql"),
    ),
    ("0007_import", include_str!("../migrations/0007_import.sql")),
    ("0008_home", include_str!("../migrations/0008_home.sql")),
    (
        "0009_counters",
        include_str!("../migrations/0009_counters.sql"),
    ),
    (
        "0010_audit_door",
        include_str!("../migrations/0010_audit_door.sql"),
    ),
    (
        "0011_tickets",
        include_str!("../migrations/0011_tickets.sql"),
    ),
    (
        "0012_changes",
        include_str!("../migrations/0012_changes.sql"),
    ),
    (
        "0013_backend",
        include_str!("../migrations/0013_backend.sql"),
    ),
    (
        "0014_journal_key",
        include_str!("../migrations/0014_journal_key.sql"),
    ),
    (
        "0015_tenants",
        include_str!("../migrations/0015_tenants.sql"),
    ),
    (
        "0016_names_to_look_in",
        include_str!("../migrations/0016_names_to_look_in.sql"),
    ),
    (
        "0017_key_facts",
        include_str!("../migrations/0017_key_facts.sql"),
    ),
];

/// The change that begins the chain of the audit trail: a part of it is the
/// program's ([`chain::begin`]).
const CHAIN: &str = "0005_audit_chain";

/// The oldest PostgreSQL the store opens: the one it is tested with
/// (docs/decisions/0010-postgresql-18-and-the-postgres-crate.md).
const OLDEST_SERVER: i32 = 18;

/// The lock two servers that start at once wait on. It is of the session:
/// if the server dies, PostgreSQL frees it. The number is "KMIPKit" in
/// ASCII.
const LOCK: i64 = 0x004b_4d49_504b_6974;

/// How long a server that is to change the schema, or the backend, waits for the
/// nodes that are alive to go: one that was just stopped is alive a moment more.
pub(crate) const LEAVING: Duration = Duration::from_secs(5);

/// Checks the server, brings the schema up to date and checks the plugin.
/// On a connection that has the schema of the catalogue as its search
/// path.
pub(crate) fn prepare(
    client: &mut Client,
    schema: &str,
    plugin: &str,
    key: &AuditKey,
    node: i32,
) -> Result<(), StoreError> {
    let row = client
        .query_one(
            "SELECT current_setting('server_version_num')::integer, \
                current_setting('server_encoding')",
            &[],
        )
        .map_err(unavailable)?;
    let (version, encoding): (i32, String) = (row.get(0), row.get(1));
    check_server(version, &encoding)?;

    client
        .execute("SELECT pg_advisory_lock($1)", &[&LOCK])
        .map_err(unavailable)?;
    let prepared = prepare_locked(client, schema, plugin, key).and_then(|()| join(client, node));
    let unlocked = client
        .execute("SELECT pg_advisory_unlock($1)", &[&LOCK])
        .map_err(unavailable);
    prepared.and(unlocked.map(|_| ()))
}

fn check_server(version_number: i32, encoding: &str) -> Result<(), StoreError> {
    let major = version_number / 10_000;
    if major < OLDEST_SERVER {
        return Err(StoreError::Invalid(format!(
            "the server is PostgreSQL {major}: the catalogue needs PostgreSQL {OLDEST_SERVER} \
             or later"
        )));
    }
    if encoding != "UTF8" {
        return Err(StoreError::Invalid(format!(
            "the database is encoded in {encoding}: the catalogue needs UTF8, to hold any text \
             of KMIP as it is"
        )));
    }
    Ok(())
}

/// Checks a catalogue that is only to be looked at: its schema is that of
/// this program, and its chain was begun with this key.
pub(crate) fn look(client: &mut Client, key: &AuditKey, node: i32) -> Result<(), StoreError> {
    join(client, node)?;
    chain::check_key(client, key)
}

/// Says that a connection is of a node that is alive, until it is closed, and
/// checks that the catalogue has the schema of this program: every connection
/// does, also one of a server that has run for a year. Whoever changes the
/// schema has the lock meanwhile, so what is seen after it is what there is.
pub(crate) fn join(client: &mut Client, node: i32) -> Result<(), StoreError> {
    client
        .execute(sql::NODE_JOINS_ALL_TENANTS, &[&node])
        .map_err(unavailable)?;
    match pending(&applied(client)?)? {
        0 => Ok(()),
        behind => Err(StoreError::Invalid(format!(
            "the catalogue lacks {behind} schema changes of this program: a server of this \
             version makes them when it starts"
        ))),
    }
}

/// The schema changes the catalogue has.
fn applied(client: &mut Client) -> Result<Vec<(i64, String)>, StoreError> {
    let rows = client.query(
        "SELECT version, name FROM schema_migrations ORDER BY version",
        &[],
    );
    let rows = rows.map_err(unavailable)?;
    Ok(rows.iter().map(|row| (row.get(0), row.get(1))).collect())
}

fn prepare_locked(
    client: &mut Client,
    schema: &str,
    plugin: &str,
    key: &AuditKey,
) -> Result<(), StoreError> {
    let exists = client
        .query_opt("SELECT 1 FROM pg_namespace WHERE nspname = $1", &[&schema])
        .map_err(unavailable)?
        .is_some();
    if !exists {
        // The name is not a value and cannot travel as a parameter. It was
        // checked when the settings were read: letters, digits and '_'.
        client
            .batch_execute(&format!("CREATE SCHEMA \"{schema}\""))
            .map_err(unavailable)?;
    }
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (\
                version bigint PRIMARY KEY, \
                name text NOT NULL, \
                applied_at timestamptz NOT NULL DEFAULT clock_timestamp())",
        )
        .map_err(unavailable)?;

    let pending = pending(&applied(client)?)?;
    if pending > 0 {
        alone(client)?;
    }
    for (index, (name, sql)) in CHANGES.iter().enumerate().skip(CHANGES.len() - pending) {
        // One change, whole or not at all, with the row that says it is
        // applied.
        let mut transaction = client.transaction().map_err(unavailable)?;
        transaction.batch_execute(sql).map_err(unavailable)?;
        if *name == CHAIN {
            chain::begin(&mut transaction, key)?;
        }
        transaction
            .execute(
                "INSERT INTO schema_migrations (version, name) VALUES ($1, $2)",
                &[&(index as i64 + 1), name],
            )
            .map_err(unavailable)?;
        transaction.commit().map_err(unavailable)?;
    }
    if pending > 0 {
        client
            .execute(sql::NODES_MAY_JOIN_ALL_TENANTS, &[])
            .map_err(unavailable)?;
    }

    // The last thing a restore puts back (docs/backup.md). Without its keys
    // a table takes two rows for one object.
    let whole = client.query_one(sql::WHOLE_ALL_TENANTS, &[]);
    if !whole.map_err(unavailable)?.get::<_, bool>(0) {
        return Err(StoreError::Invalid(
            "it lacks a part of its tables: a restore of it did not get to its end. Remove its \
             schema and restore it again, in a single transaction"
                .to_owned(),
        ));
    }

    // The first server to arrive makes the catalogue its plugin's, and its
    // place this one. One from before it knew its place is taken to be in it.
    client
        .execute(sql::META_BEGUN_ALL_TENANTS, &[&plugin])
        .map_err(unavailable)?;
    client
        .execute(sql::HOME_BEGUN_ALL_TENANTS, &[])
        .map_err(unavailable)?;
    let catalogue: String = client
        .query_one("SELECT plugin FROM meta", &[])
        .map_err(unavailable)?
        .get(0);
    if catalogue != plugin {
        return Err(StoreError::WrongPlugin {
            catalogue,
            configured: plugin.to_owned(),
        });
    }
    chain::check_key(client, key)
}

/// Waits until no other node has the catalogue, and keeps them out until this
/// one is done: they are of an earlier version, and would write in tables they
/// do not know. If they do not go it is an error, which leaves all as it was.
fn alone(client: &mut Client) -> Result<(), StoreError> {
    let until = Instant::now() + LEAVING;
    loop {
        let gone = client.query_one(sql::NODES_ARE_GONE_ALL_TENANTS, &[]);
        if gone.map_err(unavailable)?.get(0) {
            return Ok(());
        }
        if Instant::now() >= until {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let nodes = client
        .query_one(sql::NODES_ALL_TENANTS, &[])
        .map_err(unavailable)?;
    Err(StoreError::NodesAlive(
        nodes.get::<_, i64>(0).unsigned_abs(),
    ))
}

/// How many of the last changes of this program the catalogue lacks. An
/// error if the catalogue has changes this program does not know.
fn pending(applied: &[(i64, String)]) -> Result<usize, StoreError> {
    let last = applied.last().map_or(0, |(version, _)| *version);
    if last > CHANGES.len() as i64 {
        return Err(StoreError::NewerSchema {
            catalogue: u32::try_from(last).unwrap_or(u32::MAX),
            program: CHANGES.len() as u32,
        });
    }
    for (index, (version, name)) in applied.iter().enumerate() {
        if *version != index as i64 + 1 || name != CHANGES[index].0 {
            return Err(StoreError::Unavailable(format!(
                "the schema changes of the catalogue are not the ones of this program: at \
                 place {} it has number {version}",
                index + 1
            )));
        }
    }
    Ok(CHANGES.len() - applied.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied(versions: &[i64]) -> Vec<(i64, String)> {
        versions
            .iter()
            .map(|&version| {
                let name = CHANGES.get(version as usize - 1).map_or("unknown", |c| c.0);
                (version, name.to_owned())
            })
            .collect()
    }

    #[test]
    fn the_changes_are_numbered_in_order() {
        for (index, (name, sql)) in CHANGES.iter().enumerate() {
            assert!(name.starts_with(&format!("{:04}_", index + 1)), "{name}");
            assert!(!sql.trim().is_empty(), "{name}");
        }
    }

    #[test]
    fn a_catalogue_behind_gets_the_changes_it_lacks() {
        assert_eq!(pending(&[]), Ok(CHANGES.len()));
        let all: Vec<i64> = (1..=CHANGES.len() as i64).collect();
        assert_eq!(pending(&applied(&all)), Ok(0));
    }

    #[test]
    fn a_catalogue_ahead_is_refused() {
        let next = CHANGES.len() as i64 + 1;
        let mut versions: Vec<i64> = (1..=next).collect();
        assert_eq!(
            pending(&applied(&versions)),
            Err(StoreError::NewerSchema {
                catalogue: next as u32,
                program: CHANGES.len() as u32
            })
        );
        versions = vec![next + 40];
        assert!(matches!(
            pending(&applied(&versions)),
            Err(StoreError::NewerSchema { .. })
        ));
    }

    #[test]
    fn a_catalogue_with_other_changes_is_refused() {
        let renamed = vec![(1, "0001_something_else".to_owned())];
        assert!(matches!(pending(&renamed), Err(StoreError::Unavailable(_))));
    }

    #[test]
    fn an_old_server_or_another_encoding_is_refused() {
        assert_eq!(check_server(180_007, "UTF8"), Ok(()));
        assert_eq!(check_server(190_000, "UTF8"), Ok(()));
        assert!(matches!(
            check_server(170_012, "UTF8"),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            check_server(180_007, "LATIN1"),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            check_server(180_007, "SQL_ASCII"),
            Err(StoreError::Invalid(_))
        ));
    }
}
