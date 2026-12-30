//! `Store` on PostgreSQL. The statements are in `sql.rs`; the choices are in
//! docs/decisions/0010-postgresql-18-and-the-postgres-crate.md.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use kmipkit::protocol::Enumerated;
use kmipkit::spec::{Enumeration, ObjectType, State, Tag};
use kmipkit_server_core::door::users::USERS_OWNER;
use kmipkit_server_core::store::chain::{AuditHead, AuditKey, Chained};
use kmipkit_server_core::store::{
    Attribute, AuditLine, AuditSearch, Audited, By, Counted, Database, Filter, GoodTicket, Half,
    InTenant, JournalEnd, JournalEntry, JournalId, JournalKind, KeptGood, KeptTicket, KeyClass,
    KeyFact, KeyRef, LookedBack, Match, News, Node, Object, ObjectId, Place, Search, SearchKey,
    Store, StoreError, Stored, Tenant, Texts, TicketPlace, Told, Transaction, UNIQUE_NAME, Waiting,
    tenant_name,
};
use postgres::error::SqlState;
use postgres::types::{ToSql, Type};
use postgres::{Client, Row};

use crate::config::{Connection, PostgresConfig, unavailable};
use crate::{chain, schema, sql};

/// The longest identifier, tenant, owner, client, operation or name of an
/// attribute, in bytes. They are in indexes, which refuse long texts.
const MAX_NAME_BYTES: usize = 1024;

/// The longest outcome of an audit line, in bytes: 64 KiB. Those of a
/// request are a few words; that of a change of the configuration has what
/// the operator wrote of a client.
const MAX_OUTCOME_BYTES: usize = 64 << 10;

/// The longest text or binary value, in bytes: 64 MiB. PostgreSQL holds
/// more, and a KMIP message of that size is already past any limit a
/// server sets.
const MAX_VALUE_BYTES: usize = 64 << 20;

/// The longest wait the journal takes: a hundred years.
const MAX_WAIT: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

/// The catalogue on PostgreSQL.
///
/// Every thread of the server uses the same one. A transaction takes a
/// connection for as long as it lasts: there are as many connections as
/// transactions at once, and [`PostgresConfig::idle_connections`] of them
/// stay open in between.
pub struct PgStore {
    connection: Connection,
    idle: Mutex<Vec<Client>>,
    keep: usize,
    new_timeline_is_a_restore: bool,
    audit_key: AuditKey,
    /// What this node is known by among those of the catalogue: any number.
    node: i32,
}

impl PgStore {
    /// Opens the catalogue for the server that runs the plugin `plugin`.
    ///
    /// It makes the schema and the tables if they are not there, and
    /// applies the schema changes the catalogue lacks. Two servers that
    /// start at once do it one after the other. It refuses a catalogue
    /// made with another plugin ([`StoreError::WrongPlugin`]), one changed
    /// by a newer version of the server ([`StoreError::NewerSchema`]), and
    /// a PostgreSQL older than 18 or a database that is not in UTF8
    /// ([`StoreError::Invalid`]).
    pub fn open(config: &PostgresConfig, plugin: &str) -> Result<PgStore, StoreError> {
        name("the name of the plugin", plugin)?;
        let connection = config.connection()?;
        let mut client = connection.connect()?;
        // A change of the schema takes what it takes, and so does waiting for
        // another server that makes it.
        client
            .batch_execute("SET statement_timeout = 0")
            .map_err(unavailable)?;
        let node = a_number()?;
        schema::prepare(&mut client, &config.schema, plugin, &config.audit_key, node)?;
        client
            .batch_execute("RESET statement_timeout")
            .map_err(unavailable)?;
        Ok(PgStore::on(connection, client, config, node))
    }

    /// Opens a catalogue to look at it, as `audit verify` does: nothing is
    /// made and nothing is changed, so a role that may only read is enough.
    /// It refuses one whose schema is not exactly that of this program.
    pub fn look(config: &PostgresConfig) -> Result<PgStore, StoreError> {
        let connection = config.connection()?;
        let mut client = connection.connect()?;
        let node = a_number()?;
        schema::look(&mut client, &config.audit_key, node)?;
        Ok(PgStore::on(connection, client, config, node))
    }

    /// The number this node took when it opened the catalogue, as
    /// [`Store::nodes`] has it.
    pub fn node(&self) -> String {
        node_id(self.node.cast_unsigned())
    }

    /// The backend the keys are in, by what it called itself, if one ever did.
    pub fn backend(&self) -> Result<Option<String>, StoreError> {
        self.chain(backend)
    }

    /// Notes which backend the keys are in, by what it calls itself, the first
    /// time that one says it. Answers the one it was before, if it changed.
    ///
    /// Another is refused ([`StoreError::WrongBackend`]) unless whoever runs the
    /// server `accepted` it. Then nobody else may be using the one it was
    /// ([`StoreError::BackendInUse`]), and what `accepted` gives for that one is
    /// written in the audit trail.
    pub fn in_backend(
        &self,
        tenant: &str,
        now: &str,
        accepted: Option<&dyn Fn(&str) -> AuditLine>,
    ) -> Result<Option<String>, StoreError> {
        name("the identity of the backend", now)?;
        let until = Instant::now() + schema::LEAVING;
        let mut transaction = Box::new(self.started(sql::BEGIN_READ_COMMITTED)?);
        let was = transaction.step(backend)?;
        if was.as_deref() == Some(now) {
            return Ok(None);
        }
        if let Some(catalogue) = &was {
            let (catalogue, now) = (catalogue.clone(), now.to_owned());
            let Some(line) = accepted else {
                return Err(StoreError::WrongBackend { catalogue, now });
            };
            // This one is among those that are counted.
            let nodes = |client: &mut Client| -> Result<i64, StoreError> {
                let nodes = client.query_one(sql::NODES_ALL_TENANTS, &[]);
                get(&nodes.map_err(error)?, 0)
            };
            loop {
                let others = transaction.step(nodes)? - 1;
                if others <= 0 {
                    break;
                }
                if Instant::now() >= until {
                    let nodes = others.unsigned_abs();
                    return Err(StoreError::BackendInUse {
                        catalogue,
                        now,
                        nodes,
                    });
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            transaction.audit(tenant, &[line(&catalogue)])?;
        }
        transaction.step(|client| {
            let noted = client.execute(sql::BACKEND_IS_ALL_TENANTS, &[&now]);
            noted.map(drop).map_err(error)
        })?;
        transaction.commit()?;
        Ok(was)
    }

    /// Notes that the catalogue was restored from a copy, for the restores
    /// it cannot see: [`Store::restored`] says so until somebody accepts it.
    pub fn mark_restored(&self) -> Result<(), StoreError> {
        self.chain(|client| {
            let marked = client.execute(sql::HOME_LEFT_ALL_TENANTS, &[]);
            marked.map(drop).map_err(error)
        })
    }

    fn on(connection: Connection, client: Client, config: &PostgresConfig, node: i32) -> PgStore {
        PgStore {
            connection,
            idle: Mutex::new(vec![client]),
            keep: config.idle_connections,
            new_timeline_is_a_restore: config.new_timeline_is_a_restore,
            audit_key: config.audit_key.clone(),
            node,
        }
    }

    fn idle(&self) -> std::sync::MutexGuard<'_, Vec<Client>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn give_back(&self, client: Client) {
        let mut idle = self.idle();
        if !client.is_closed() && idle.len() < self.keep {
            idle.push(client);
        }
    }

    /// A new connection, of a node that is alive. A newer server may have
    /// changed the schema since the last one: then there is none.
    fn connect(&self) -> Result<Client, StoreError> {
        let mut client = self.connection.connect()?;
        schema::join(&mut client, self.node)?;
        Ok(client)
    }

    /// A transaction that starts with this statement.
    fn started(&self, begin: &str) -> Result<PgTransaction<'_>, StoreError> {
        // A connection that was idle may have died meanwhile (the database
        // restarted): it is dropped and the next one tried. A new one that
        // fails is the answer.
        loop {
            let idle = self.idle().pop();
            let fresh = idle.is_none();
            let mut client = match idle {
                Some(client) => client,
                None => self.connect()?,
            };
            match client.batch_execute(begin) {
                Ok(()) => {
                    return Ok(PgTransaction {
                        store: self,
                        client: Some(client),
                        failed: false,
                    });
                }
                Err(error) if fresh => return Err(unavailable(error)),
                Err(_) => {}
            }
        }
    }

    /// One step of the server's own task, on the chain of the audit trail or
    /// of the comparison with the backend, in a transaction of its own.
    fn chain<T>(
        &self,
        work: impl FnOnce(&mut Client) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut transaction = Box::new(self.started(sql::BEGIN_READ_COMMITTED)?);
        let done = transaction.step(work)?;
        transaction.commit()?;
        Ok(done)
    }
}

impl Store for PgStore {
    fn begin(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        Ok(Box::new(self.started(sql::BEGIN)?))
    }

    fn begin_in_turn(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        let mut transaction = self.started(sql::BEGIN)?;
        let turn = |client: &mut Client| Ok(client.batch_execute(sql::BEGIN_TURN));
        match transaction.step(turn)? {
            Ok(()) => Ok(Box::new(transaction)),
            // PostgreSQL answered: the turn did not come in time.
            Err(late) if late.as_db_error().is_some() => {
                drop(transaction);
                self.begin()
            }
            Err(failure) => Err(error(failure)),
        }
    }

    fn begin_adding(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        Ok(Box::new(self.started(sql::BEGIN_READ_COMMITTED)?))
    }

    fn clock(&self) -> Result<SystemTime, StoreError> {
        self.chain(|client| {
            let row = client
                .query_one(sql::CLOCK_ALL_TENANTS, &[])
                .map_err(error)?;
            get(&row, 0)
        })
    }

    fn tenants(&self) -> Result<Vec<Tenant>, StoreError> {
        self.chain(|client| {
            let rows = client.query(sql::TENANTS_ALL_TENANTS, &[]);
            let tenant = |row: &Row| {
                Ok(Tenant {
                    name: get(row, 0)?,
                    added: get(row, 1)?,
                    closed: get(row, 2)?,
                })
            };
            rows.map_err(error)?.iter().map(tenant).collect()
        })
    }

    fn changes(&self, after: Place, most: u32) -> Result<News, StoreError> {
        let number = |text: String| text.parse::<u64>().map_err(|_| shape());
        self.chain(|client| {
            let (xid, place) = (after.0.to_string(), after.1);
            let rows = client.query(sql::CHANGES_ALL_TENANTS, &[&xid, &place, &i64::from(most)]);
            let rows = rows.map_err(error)?;
            let first = rows.first().ok_or_else(shape)?;
            let mut news = News {
                told: Vec::new(),
                until: (number(get(first, 0)?)?, -1),
                at: get(first, 1)?,
                more: false,
            };
            let mut last = after;
            for row in &rows {
                let Some(xid) = get::<Option<String>>(row, 2)? else {
                    continue;
                };
                last = (number(xid)?, get(row, 3)?);
                let told = Told {
                    object: ObjectId(get(row, 4)?),
                    owner: get(row, 5)?,
                    changed: get(row, 6)?,
                    gone: get(row, 7)?,
                    replaced: get::<Option<_>>(row, 8)?.map(ObjectId),
                };
                news.told.push((get(row, 9)?, told));
            }
            // A page that is full: there may be more. With none asked for, how far
            // it is.
            if most > 0 && u32::try_from(news.told.len()) == Ok(most) {
                (news.until, news.more) = (last, true);
            }
            Ok(news)
        })
    }

    fn forget_changes(&self, before: Place) -> Result<(), StoreError> {
        self.chain(|client| {
            let before = before.0.to_string();
            let forgotten = client.execute(sql::FORGET_CHANGES_ALL_TENANTS, &[&before]);
            forgotten.map(drop).map_err(error)
        })
    }

    fn chain_audit(&self, most: u32) -> Result<u32, StoreError> {
        self.chain(|client| chain::place(client, &self.audit_key, most))
    }

    fn audit_head(&self) -> Result<AuditHead, StoreError> {
        self.chain(chain::head)
    }

    fn audit_chained(&self, after: (u64, i64), most: u32) -> Result<Vec<Chained>, StoreError> {
        self.chain(|client| chain::chained(client, after, most))
    }

    fn audit_back(
        &self,
        search: &AuditSearch,
        before: Option<i64>,
        most: u32,
        look_at: u32,
    ) -> Result<LookedBack, StoreError> {
        let of_the_object = match &search.object {
            Some(object) => self.chain(|client| chain::has_few(client, search, object, look_at))?,
            None => false,
        };
        // Each piece apart: none is long.
        let mut found = LookedBack::default();
        let mut from = before.unwrap_or(i64::MAX);
        while self.chain(|client| {
            chain::back(
                client,
                search,
                of_the_object,
                &mut found,
                &mut from,
                most,
                look_at,
            )
        })? {}
        Ok(found)
    }

    fn audit_sent(&self, place: u64) -> Result<(), StoreError> {
        self.chain(|client| chain::sent(client, place))
    }

    fn objects_with_key(
        &self,
        tenant: &str,
        after: Option<&ObjectId>,
        most: u32,
    ) -> Result<Vec<ObjectId>, StoreError> {
        let after = after.map_or("", |after| &after.0);
        self.chain(|client| {
            let rows = client.query(sql::OBJECTS_WITH_KEY, &[&tenant, &after, &i64::from(most)]);
            let rows = rows.map_err(error)?;
            Ok(rows.iter().map(|row| ObjectId(row.get(0))).collect())
        })
    }

    fn with_no_hash(
        &self,
        tenant: &str,
        object_type: ObjectType,
        after: Option<&ObjectId>,
        most: u32,
    ) -> Result<Vec<ObjectId>, StoreError> {
        let after = after.map_or("", |after| &after.0);
        self.chain(|client| {
            let rows = client.query(
                sql::WITH_NO_HASH,
                &[
                    &tenant,
                    &after,
                    &i64::from(most),
                    &i64::from(Enumerated::from(object_type).value()),
                ],
            );
            let rows = rows.map_err(error)?;
            Ok(rows.iter().map(|row| ObjectId(row.get(0))).collect())
        })
    }

    fn known_keys(&self, keys: &[KeyRef]) -> Result<Vec<KeyRef>, StoreError> {
        let keys: Vec<&[u8]> = keys.iter().map(|key| &key.0[..]).collect();
        self.chain(|client| {
            let rows = client.query(sql::KNOWN_KEYS_ALL_TENANTS, &[&keys]);
            let rows = rows.map_err(error)?;
            Ok(rows.iter().map(|row| KeyRef(row.get(0))).collect())
        })
    }

    fn waiting(&self, sent_out: bool) -> Result<Waiting, StoreError> {
        self.chain(|client| {
            let row = client.query_one(sql::WAITING_ALL_TENANTS, &[&sent_out]);
            let row = row.map_err(error)?;
            // A clock that was put back makes nothing older than now.
            let since = |column| {
                let since: Option<i64> = get(&row, column)?;
                Ok(Duration::from_millis(since.unwrap_or(0).max(0) as u64))
            };
            Ok(Waiting {
                journal: unsigned(get(&row, 0)?)?,
                journal_oldest: since(1)?,
                audit: unsigned(get(&row, 2)?)?,
                audit_oldest: since(3)?,
            })
        })
    }

    fn nodes(&self) -> Result<Vec<Node>, StoreError> {
        self.chain(|client| {
            let rows = client.query(sql::NODES_OF_THE_CATALOGUE_ALL_TENANTS, &[]);
            let node = |row: &Row| {
                let number = u32::try_from(get::<i64>(row, 0)?).map_err(|_| shape())?;
                Ok(Node {
                    id: node_id(number),
                    address: get(row, 1)?,
                    since: get(row, 2)?,
                })
            };
            rows.map_err(error)?.iter().map(node).collect()
        })
    }

    fn objects_counted(&self, now: i64, protect_stop: bool) -> Result<Vec<Counted>, StoreError> {
        let state = |state: State| i64::from(state.value());
        let states = [State::PreActive, State::Active, State::Deactivated].map(state);
        self.chain(|client| {
            let values: [&(dyn ToSql + Sync); 5] =
                [&now, &states[0], &states[1], &states[2], &protect_stop];
            let rows = client.query(sql::OBJECTS_COUNTED_ALL_TENANTS, &values);
            let counted = |row: &Row| {
                Ok(Counted {
                    object_type: enumerated(get(row, 0)?)?,
                    state: enumerated(get(row, 1)?)?,
                    count: unsigned(get(row, 2)?)?,
                })
            };
            rows.map_err(error)?.iter().map(counted).collect()
        })
    }

    fn database(&self) -> Result<Database, StoreError> {
        self.chain(|client| {
            let began = Instant::now();
            client.batch_execute("").map_err(error)?;
            let took = began.elapsed();
            let row = client.query_one(sql::DATABASE_ALL_TENANTS, &[]);
            let row = row.map_err(error)?;
            let tls: Option<String> = get(&row, 1)?;
            Ok(Database {
                version: get(&row, 0)?,
                tls: tls.map(|tls| tls.trim_start_matches("TLSv").to_owned()),
                bytes: unsigned(get(&row, 2)?)?,
                connections: (unsigned(get(&row, 3)?)?, unsigned(get(&row, 4)?)?),
                took,
            })
        })
    }

    fn journal_open_all_tenants(
        &self,
        tenant: Option<&str>,
        after: Option<JournalId>,
        most: u32,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        let after = after.map_or(0, |after| after.0);
        self.chain(|client| {
            let values: [&(dyn ToSql + Sync); 3] = [&after, &i64::from(most), &tenant];
            let rows = client.query(sql::JOURNAL_OPEN_ALL_TENANTS, &values);
            rows.map_err(error)?.iter().map(journal_entry).collect()
        })
    }

    fn restored(&self) -> Result<Option<String>, StoreError> {
        let (home, here) = self.chain(|client| {
            let row = client.query_one(sql::HOME_ALL_TENANTS, &[]);
            let row = row.map_err(error)?;
            Ok((get::<String>(&row, 0)?, get::<String>(&row, 1)?))
        })?;
        Ok(moved(&home, &here, self.new_timeline_is_a_restore))
    }
}

fn node_id(number: u32) -> String {
    format!("{number:08x}")
}

fn a_number() -> Result<i32, StoreError> {
    let mut number = [0; 4];
    openssl::rand::rand_bytes(&mut number)
        .map_err(|error| StoreError::Unavailable(format!("no random number: {error}")))?;
    Ok(i32::from_be_bytes(number))
}

/// Why a catalogue whose place was `home` and that is `here` was restored
/// from a copy, if it was. The last part of the two is the timeline.
fn moved(home: &str, here: &str, new_timeline_is_a_restore: bool) -> Option<String> {
    if home == here {
        return None;
    }
    if home.is_empty() {
        return Some("whoever restored it said so".to_owned());
    }
    match (home.rsplit_once('/'), here.rsplit_once('/')) {
        (Some((home, before)), Some((here, now))) if home == here => new_timeline_is_a_restore
            .then(|| {
                format!(
                    "its PostgreSQL began timeline {now}, and it was on {before}: it went back to \
                     a point in time, or a standby took the place of the primary"
                )
            }),
        _ => Some("it is in another place than the one it was used in".to_owned()),
    }
}

/// One transaction of PostgreSQL, at the level `SERIALIZABLE` unless it is of
/// the server's own task ([`PgStore::chain`]).
struct PgTransaction<'a> {
    store: &'a PgStore,
    /// `None` once committed.
    client: Option<Client>,
    /// A step failed. PostgreSQL would answer `COMMIT` with a rollback and
    /// no error: the commit is never sent.
    failed: bool,
}

impl PgTransaction<'_> {
    /// One step. An error ends the transaction.
    fn step<T>(
        &mut self,
        work: impl FnOnce(&mut Client) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let client = match &mut self.client {
            Some(client) if !self.failed => client,
            _ => return Err(StoreError::Aborted),
        };
        let result = work(client);
        self.failed = result.is_err();
        result
    }
}

/// The backend of the catalogue, and nobody else changes it until the
/// transaction ends.
fn backend(client: &mut Client) -> Result<Option<String>, StoreError> {
    let row = client.query_one(sql::BACKEND_ALL_TENANTS, &[]);
    get(&row.map_err(error)?, 0)
}

impl Drop for PgTransaction<'_> {
    fn drop(&mut self) {
        if let Some(mut client) = self.client.take() {
            // If the rollback does not arrive, the connection is closed,
            // which rolls back too.
            if client.batch_execute("ROLLBACK").is_ok() {
                self.store.give_back(client);
            }
        }
    }
}

impl Transaction for PgTransaction<'_> {
    fn insert_object(&mut self, tenant: &str, object: &Object) -> Result<(), StoreError> {
        self.step(|client| {
            remember(client, tenant, object, true)?;
            let fields = Fields::of(tenant, object)?;
            let done = client.execute(
                sql::INSERT_OBJECT,
                &[
                    &tenant,
                    &object.id.0,
                    &fields.object_type,
                    &fields.state,
                    &object.owner,
                    &fields.key,
                    &fields.class,
                    &fields.format,
                    &object.public,
                    &fields.beside[0],
                    &fields.beside[1],
                    &fields.beside[2],
                    &fields.beside[3],
                    &fields.label,
                    &fields.names,
                ],
            );
            if done.map_err(error)? == 0 {
                return Err(StoreError::NoTenant);
            }
            insert_attributes(client, tenant, object)?;
            insert_names(client, tenant, object, Vec::new())
        })
    }

    fn object(&mut self, tenant: &str, id: &ObjectId) -> Result<Option<Stored>, StoreError> {
        self.step(|client| {
            let found = client.query_opt(sql::SELECT_OBJECT, &[&tenant, &id.0]);
            let Some(row) = found.map_err(error)? else {
                return Ok(None);
            };
            let attributes = client
                .query(sql::SELECT_ATTRIBUTES, &[&tenant, &id.0])
                .map_err(error)?
                .iter()
                .map(attribute)
                .collect::<Result<Vec<Attribute>, StoreError>>()?;
            let class: Option<String> = get(&row, 5)?;
            Ok(Some(Stored {
                version: unsigned(get::<i64>(&row, 0)?)?,
                object: Object {
                    id: id.clone(),
                    object_type: enumerated(get(&row, 1)?)?,
                    state: enumerated(get(&row, 2)?)?,
                    owner: get(&row, 3)?,
                    key: get::<Option<Vec<u8>>>(&row, 4)?.map(KeyRef),
                    class: class.as_deref().map(class_of).transpose()?,
                    format: get::<Option<i64>>(&row, 6)?.map(enumerated).transpose()?,
                    public: get(&row, 7)?,
                    label: get::<Option<String>>(&row, 8)?.map(ObjectId),
                    attributes,
                },
            }))
        })
    }

    fn replace_object(
        &mut self,
        tenant: &str,
        version: u64,
        object: &Object,
    ) -> Result<(), StoreError> {
        self.step(|client| {
            // Before the rows it had are gone.
            remember(client, tenant, object, false)?;
            let fields = Fields::of(tenant, object)?;
            let changed = client.execute(
                sql::UPDATE_OBJECT,
                &[
                    &tenant,
                    &object.id.0,
                    &read_version(version),
                    &fields.object_type,
                    &fields.state,
                    &object.owner,
                    &fields.key,
                    &fields.class,
                    &fields.format,
                    &object.public,
                    &fields.beside[0],
                    &fields.beside[1],
                    &fields.beside[2],
                    &fields.beside[3],
                    &fields.label,
                    &fields.names,
                ],
            );
            if changed.map_err(error)? == 0 {
                return Err(why_not(
                    client,
                    sql::OBJECT_EXISTS,
                    &[&tenant, &object.id.0],
                ));
            }
            let had = client
                .query(sql::NAMES_HAD, &[&tenant, &object.id.0, &UNIQUE_NAME])
                .map_err(error)?;
            let had = had.iter().map(|row| row.get(0)).collect();
            client
                .execute(sql::DELETE_ATTRIBUTES, &[&tenant, &object.id.0])
                .map_err(error)?;
            client
                .execute(sql::DELETE_NAMES, &[&tenant, &object.id.0])
                .map_err(error)?;
            insert_attributes(client, tenant, object)?;
            insert_names(client, tenant, object, had)
        })
    }

    fn key_fact(&mut self, tenant: &str, hash: &str) -> Result<KeyFact, StoreError> {
        self.step(|client| fact(client, tenant, hash))
    }

    fn made_for(&mut self, tenant: &str, hash: &str, what: &str) -> Result<(), StoreError> {
        self.step(|client| {
            client
                .execute(sql::NOTE_USE, &[&tenant, &hash, &what])
                .map_err(error)?;
            let noted = client.query_one(sql::NOTED_USE, &[&tenant, &hash]);
            match noted.map_err(error)?.get::<_, Option<String>>(0) {
                Some(noted) if noted == what => Ok(()),
                _ => Err(StoreError::OtherUse),
            }
        })
    }

    fn name_taken(&mut self, tenant: &str, name: &str) -> Result<bool, StoreError> {
        self.step(|client| {
            text("a name", name)?;
            let found = client.query_opt(sql::NAME_TAKEN, &[&tenant, &name]);
            Ok(found.map_err(error)?.is_some())
        })
    }

    fn delete_object(
        &mut self,
        tenant: &str,
        version: u64,
        id: &ObjectId,
    ) -> Result<(), StoreError> {
        self.step(|client| {
            // The attributes go with the object: the table says so.
            let removed = client.execute(
                sql::DELETE_OBJECT,
                &[&tenant, &id.0, &read_version(version)],
            );
            if removed.map_err(error)? == 0 {
                return Err(why_not(client, sql::OBJECT_EXISTS, &[&tenant, &id.0]));
            }
            Ok(())
        })
    }

    fn find_objects(&mut self, tenant: &str, search: &Search) -> Result<Vec<ObjectId>, StoreError> {
        self.step(|client| {
            let sought = Sought::of(search)?;
            let mut values: Vec<&(dyn ToSql + Sync)> = vec![&tenant];
            let mut statement = sought.statement(sql::FIND, search, &mut values)?;
            statement.push_str(sql::FIND_ORDER);
            let (s, v) = (&mut statement, &mut values);
            find_part(s, v, sql::FIND_LIMIT, &sought.limit);
            find_part(s, v, sql::FIND_OFFSET, &sought.offset);
            let rows = client.query(&statement, &values).map_err(error)?;
            rows.iter().map(|row| get(row, 0).map(ObjectId)).collect()
        })
    }

    fn count_objects(
        &mut self,
        tenant: &str,
        search: &Search,
        most: u32,
    ) -> Result<u32, StoreError> {
        self.step(|client| {
            let sought = Sought::of(search)?;
            let most = i64::from(most);
            let mut values: Vec<&(dyn ToSql + Sync)> = vec![&tenant];
            let mut statement = sought.statement(sql::COUNT, search, &mut values)?;
            find_part(&mut statement, &mut values, sql::FIND_COUNTED_TO, &most);
            statement.push_str(sql::FIND_COUNTED);
            let row = client.query_one(&statement, &values).map_err(error)?;
            u32::try_from(get::<i64>(&row, 0)?).map_err(|_| shape())
        })
    }

    fn find_of_every_client(
        &mut self,
        tenant: &str,
        owner: Option<&str>,
        search: &Search,
        before: Option<i64>,
    ) -> Result<Vec<(i64, ObjectId)>, StoreError> {
        self.step(|client| {
            let sought = Sought::of(search)?;
            let mut values: Vec<&(dyn ToSql + Sync)> = vec![&tenant, &owner];
            let mut statement = sql::EVERY_CLIENT.to_owned();
            let (s, v) = (&mut statement, &mut values);
            sought.conditions(search, s, v)?;
            if let Some(before) = &before {
                find_part(s, v, sql::FIND_BEFORE, before);
            }
            s.push_str(sql::FIND_ORDER);
            find_part(s, v, sql::FIND_LIMIT, &sought.limit);
            let rows = client.query(&statement, &values).map_err(error)?;
            let found = |row: &Row| Ok((get(row, 1)?, ObjectId(get(row, 0)?)));
            rows.iter().map(found).collect()
        })
    }

    fn those_of_every_client(
        &mut self,
        tenant: &str,
        ids: &[&str],
    ) -> Result<Vec<ObjectId>, StoreError> {
        // No identifier has a zero byte, nor can PostgreSQL be asked for one.
        let ids: Vec<_> = ids.iter().filter(|id| !id.contains('\0')).collect();
        self.step(|client| {
            let rows = client.query(sql::THOSE_OF_EVERY_CLIENT, &[&tenant, &ids]);
            let rows = rows.map_err(error)?;
            rows.iter().map(|row| Ok(ObjectId(get(row, 0)?))).collect()
        })
    }

    fn groups_of_every_client(
        &mut self,
        tenant: &str,
        ids: &[&str],
    ) -> Result<Vec<ObjectId>, StoreError> {
        let ids: Vec<_> = ids.iter().filter(|id| !id.contains('\0')).collect();
        let group = i64::from(ObjectType::Group.value());
        let gone = [State::Destroyed, State::DestroyedCompromised];
        let gone = gone.map(|state| i64::from(state.value())).to_vec();
        self.step(|client| {
            let values: [&(dyn ToSql + Sync); 5] = [&tenant, &ids, &group, &gone, &USERS_OWNER];
            let rows = client.query(sql::GROUPS_OF_EVERY_CLIENT, &values);
            let rows = rows.map_err(error)?;
            rows.iter().map(|row| Ok(ObjectId(get(row, 0)?))).collect()
        })
    }

    fn count_of_every_client(
        &mut self,
        tenant: &str,
        owner: Option<&str>,
        search: &Search,
        most: u32,
    ) -> Result<u32, StoreError> {
        self.step(|client| {
            let sought = Sought::of(search)?;
            let most = i64::from(most);
            let mut values: Vec<&(dyn ToSql + Sync)> = vec![&tenant, &owner];
            let mut statement = [sql::FIND_COUNT_OF, sql::EVERY_CLIENT].concat();
            sought.conditions(search, &mut statement, &mut values)?;
            find_part(&mut statement, &mut values, sql::FIND_COUNTED_TO, &most);
            statement.push_str(sql::FIND_COUNTED);
            let row = client.query_one(&statement, &values).map_err(error)?;
            u32::try_from(get::<i64>(&row, 0)?).map_err(|_| shape())
        })
    }

    fn journal_open(
        &mut self,
        tenant: &str,
        object: &ObjectId,
        label: Option<&ObjectId>,
        kind: JournalKind,
        deadline: Duration,
    ) -> Result<JournalId, StoreError> {
        self.step(|client| {
            name("the tenant", tenant)?;
            name("the identifier of the object", &object.0)?;
            let label = label.map(|label| label.0.as_str());
            if let Some(label) = label {
                name("the label of the key", label)?;
            }
            let row = client.query_opt(
                sql::JOURNAL_OPEN,
                &[
                    &tenant,
                    &object.0,
                    &kind_text(kind)?,
                    &milliseconds(deadline)?,
                    &label,
                ],
            );
            let row = row.map_err(error)?.ok_or(StoreError::NoTenant)?;
            Ok(JournalId(get(&row, 0)?))
        })
    }

    fn journal_close(
        &mut self,
        tenant: &str,
        entry: JournalId,
        end: JournalEnd,
        error_text: Option<&str>,
    ) -> Result<(), StoreError> {
        self.step(|client| {
            if let Some(error_text) = error_text {
                text("the error of the journal", error_text)?;
            }
            let phase = match end {
                JournalEnd::Done => "done",
                JournalEnd::Failed => "failed",
                JournalEnd::Undone => "undone",
                _ => return Err(unknown("end of an operation")),
            };
            let closed = client.execute(
                sql::JOURNAL_CLOSE,
                &[&tenant, &entry.0, &phase, &error_text],
            );
            if closed.map_err(error)? == 0 {
                return Err(why_not(client, sql::JOURNAL_EXISTS, &[&tenant, &entry.0]));
            }
            Ok(())
        })
    }

    fn journal_key(
        &mut self,
        tenant: &str,
        entry: JournalId,
        key: &KeyRef,
    ) -> Result<(), StoreError> {
        self.step(|client| {
            let noted = client.execute(sql::JOURNAL_KEY, &[&tenant, &entry.0, &key.0]);
            if noted.map_err(error)? == 0 {
                return Err(why_not(client, sql::JOURNAL_EXISTS, &[&tenant, &entry.0]));
            }
            Ok(())
        })
    }

    fn journal_retry(
        &mut self,
        tenant: &str,
        entry: JournalId,
        error_text: &str,
        again: Duration,
    ) -> Result<(), StoreError> {
        self.step(|client| {
            text("the error of the journal", error_text)?;
            let noted = client.execute(
                sql::JOURNAL_RETRY,
                &[&tenant, &entry.0, &error_text, &milliseconds(again)?],
            );
            if noted.map_err(error)? == 0 {
                return Err(why_not(client, sql::JOURNAL_EXISTS, &[&tenant, &entry.0]));
            }
            Ok(())
        })
    }

    fn journal_take(
        &mut self,
        tenant: &str,
        entry: JournalId,
        during: Duration,
    ) -> Result<bool, StoreError> {
        self.step(|client| {
            let values: [&(dyn ToSql + Sync); 3] = [&tenant, &entry.0, &milliseconds(during)?];
            Ok(client.execute(sql::JOURNAL_TAKE, &values).map_err(error)? == 1)
        })
    }

    fn journal_open_on(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Option<JournalEntry>, StoreError> {
        self.step(|client| {
            let row = client.query_opt(sql::JOURNAL_OPEN_ON, &[&tenant, &object.0]);
            row.map_err(error)?.as_ref().map(journal_entry).transpose()
        })
    }

    fn labelled(&mut self, label: &ObjectId) -> Result<Option<InTenant>, StoreError> {
        self.step(|client| {
            text("a label", &label.0)?;
            let row = client.query_opt(sql::LABELLED_ALL_TENANTS, &[&label.0]);
            row.map_err(error)?.as_ref().map(in_tenant).transpose()
        })
    }

    fn identified(&mut self, id: &ObjectId) -> Result<Vec<InTenant>, StoreError> {
        self.step(|client| {
            text("an identifier", &id.0)?;
            let rows = client.query(sql::IDENTIFIED_ALL_TENANTS, &[&id.0]);
            rows.map_err(error)?.iter().map(in_tenant).collect()
        })
    }

    fn object_of_key(&mut self, key: &KeyRef) -> Result<Option<InTenant>, StoreError> {
        self.step(|client| {
            let row = client.query_opt(sql::OBJECT_OF_KEY_ALL_TENANTS, &[&key.0]);
            row.map_err(error)?.as_ref().map(in_tenant).transpose()
        })
    }

    fn add_tenant(&mut self, tenant: &str) -> Result<(), StoreError> {
        self.step(|client| {
            tenant_name(tenant).map_err(|why| StoreError::Invalid(why.to_owned()))?;
            let added = client.execute(sql::ADD_TENANT_ALL_TENANTS, &[&tenant]);
            added.map(drop).map_err(error)
        })
    }

    fn close_tenant(&mut self, tenant: &str) -> Result<(), StoreError> {
        self.step(|client| {
            let closed = client.execute(sql::CLOSE_TENANT_ALL_TENANTS, &[&tenant]);
            if closed.map_err(error)? == 0 {
                return Err(StoreError::NotFound);
            }
            let ended = client.execute(sql::END_TICKETS_OF, &[&tenant]);
            ended.map(drop).map_err(error)
        })
    }

    fn tenant_has(&mut self, tenant: &str) -> Result<(u64, u64, u64), StoreError> {
        self.step(|client| {
            let row = client.query_one(sql::TENANT_HAS, &[&tenant]);
            let row = row.map_err(error)?;
            let count = |column| unsigned(get(&row, column)?);
            Ok((count(0)?, count(1)?, count(2)?))
        })
    }

    fn forget_objects(
        &mut self,
        tenant: &str,
        with_keys: bool,
        most: u32,
    ) -> Result<Vec<(ObjectId, Option<ObjectId>)>, StoreError> {
        self.step(|client| {
            let values: [&(dyn ToSql + Sync); 3] = [&tenant, &with_keys, &i64::from(most)];
            let rows = client.query(sql::FORGET_OBJECTS, &values);
            let gone = |row: &Row| {
                let label: Option<String> = get(row, 1)?;
                Ok((ObjectId(get(row, 0)?), label.map(ObjectId)))
            };
            rows.map_err(error)?.iter().map(gone).collect()
        })
    }

    fn journal_due_all_tenants(&mut self, limit: u32) -> Result<Vec<JournalEntry>, StoreError> {
        self.step(|client| {
            let rows = client.query(sql::JOURNAL_DUE_ALL_TENANTS, &[&i64::from(limit)]);
            rows.map_err(error)?.iter().map(journal_entry).collect()
        })
    }

    fn accept_restored(&mut self, note: &str) -> Result<Vec<JournalEntry>, StoreError> {
        self.step(|client| {
            text("the note of the journal", note)?;
            let accepted = client.execute(sql::HOME_ACCEPTED_ALL_TENANTS, &[]);
            if accepted.map_err(error)? == 0 {
                return Err(StoreError::NotFound);
            }
            let ended = client.execute(sql::END_TICKETS_ALL_TENANTS, &[]);
            ended.map_err(error)?;
            let ended = client.execute(sql::END_CHANGES_ALL_TENANTS, &[]);
            ended.map_err(error)?;
            let left = client.query(sql::JOURNAL_LEAVE_ALL_TENANTS, &[&note]);
            left.map_err(error)?.iter().map(journal_entry).collect()
        })
    }

    fn tell(&mut self, tenant: &str, changes: &[Told]) -> Result<(), StoreError> {
        self.step(|client| {
            for (place, told) in (0_i32..).zip(changes) {
                let replaced = told.replaced.as_ref().map(|id| &id.0);
                // With the types, it is one round trip and not two.
                let row: [(&(dyn ToSql + Sync), Type); 6] = [
                    (&tenant, Type::TEXT),
                    (&place, Type::INT4),
                    (&told.object.0, Type::TEXT),
                    (&told.changed, Type::TEXT_ARRAY),
                    (&told.gone, Type::TEXT_ARRAY),
                    (&replaced, Type::TEXT),
                ];
                let added = client.query_typed(sql::INSERT_CHANGE, &row);
                added.map_err(error)?;
            }
            Ok(())
        })
    }

    fn keep_ticket(
        &mut self,
        tenant: &str,
        ticket: &KeptTicket,
        lasts: Duration,
        longest: Duration,
        most: u32,
    ) -> Result<bool, StoreError> {
        let (until, forget) = (milliseconds(lasts)?, milliseconds(lasts + longest)?);
        self.step(|client| {
            name("the tenant", tenant)?;
            name("the client of a ticket", &ticket.client)?;
            if let Some(user) = &ticket.user {
                name("the user of a ticket", user)?;
            }
            let of: [&(dyn ToSql + Sync); 3] = [&tenant, &ticket.client, &ticket.user];
            let forgotten = client.execute(sql::FORGET_TICKETS, &of[..1]);
            forgotten.map_err(error)?;
            let good = client.query_one(sql::GOOD_TICKETS, &of).map_err(error)?;
            let (good, most) = (get::<i64>(&good, 0)?, i64::from(most));
            if good >= most {
                return Ok(false);
            }
            let over = 2 * most - good - 1;
            let [tenant, of_client, user] = of;
            let forgotten =
                client.execute(sql::FORGET_OLD_TICKETS, &[tenant, of_client, user, &over]);
            forgotten.map_err(error)?;
            let kept = client.execute(
                sql::INSERT_TICKET,
                &[
                    tenant,
                    of_client,
                    user,
                    &&ticket.value[..],
                    &&ticket.certificate[..],
                    &ticket.verifier.as_ref().map(|verifier| &verifier[..]),
                    &ticket.uses_left.map(i64::from),
                    &until,
                    &forget,
                ],
            );
            kept.map_err(error)?;
            Ok(true)
        })
    }

    fn ticket(
        &mut self,
        tenant: &str,
        value: &[u8; 32],
    ) -> Result<Option<(KeptTicket, bool)>, StoreError> {
        self.step(|client| {
            let row = client.query_opt(sql::TICKET, &[&tenant, &&value[..]]);
            let Some(row) = row.map_err(error)? else {
                return Ok(None);
            };
            let hash = |bytes: Vec<u8>| <[u8; 32]>::try_from(bytes).map_err(|_| shape());
            let left = get::<Option<i64>>(&row, 4)?.map(u32::try_from);
            let ticket = KeptTicket {
                value: *value,
                client: get(&row, 0)?,
                certificate: hash(get(&row, 1)?)?,
                user: get(&row, 2)?,
                verifier: get::<Option<_>>(&row, 3)?.map(hash).transpose()?,
                uses_left: left.transpose().map_err(|_| shape())?,
            };
            Ok(Some((ticket, get(&row, 5)?)))
        })
    }

    fn good_tickets(
        &mut self,
        tenant: &str,
        of_client: &str,
        after: Option<TicketPlace>,
        most: u32,
    ) -> Result<Vec<KeptGood>, StoreError> {
        self.step(|client| {
            let (from, read) = after.unzip();
            let (most, read) = (i64::from(most), i64::from(read.unwrap_or_default()));
            let asked: [&(dyn ToSql + Sync); 5] = [&tenant, &of_client, &from, &most, &read];
            let rows = client.query(sql::GOOD_TICKETS_OF, &asked).map_err(error)?;
            let hash = |bytes: Vec<u8>| <[u8; 32]>::try_from(bytes).map_err(|_| shape());
            let ticket = |row: &Row| {
                let left = get::<Option<i64>>(row, 3)?.map(u32::try_from);
                let ticket = GoodTicket {
                    certificate: hash(get(row, 0)?)?,
                    user: get(row, 1)?,
                    until: get(row, 2)?,
                    uses_left: left.transpose().map_err(|_| shape())?,
                };
                Ok((ticket, get::<Option<_>>(row, 4)?.map(hash).transpose()?))
            };
            rows.iter().map(ticket).collect()
        })
    }

    fn use_ticket(&mut self, tenant: &str, value: &[u8; 32]) -> Result<bool, StoreError> {
        self.step(|client| {
            let used = client.execute(sql::USE_TICKET, &[&tenant, &&value[..]]);
            Ok(used.map_err(error)? == 1)
        })
    }

    fn end_ticket(
        &mut self,
        tenant: &str,
        value: &[u8; 32],
        longest: Duration,
    ) -> Result<bool, StoreError> {
        let forget = milliseconds(longest)?;
        self.step(|client| {
            let ended = client.execute(sql::END_TICKET, &[&tenant, &&value[..], &forget]);
            Ok(ended.map_err(error)? == 1)
        })
    }

    fn audit(&mut self, tenant: &str, lines: &[AuditLine]) -> Result<(), StoreError> {
        let key = &self.store.audit_key;
        self.step(|client| {
            name("the tenant", tenant)?;
            for line in lines {
                if let Some(client_name) = &line.client {
                    name("the client of an audit line", client_name)?;
                }
                if let Some(user) = &line.user {
                    name("the user of an audit line", user)?;
                }
                if let Some(door) = &line.door {
                    name("the door of an audit line", door)?;
                }
                name("the operation of an audit line", &line.operation)?;
                if let Some(object) = &line.object {
                    name("the identifier of the object", &object.0)?;
                }
                if let Some(outcome) = &line.outcome {
                    within("the outcome of an audit line", outcome, MAX_OUTCOME_BYTES)?;
                }
            }
            chain::add(client, key, tenant, lines)
        })
    }

    fn count(&mut self, tenant: &str, uses: &[(ObjectId, &str, i64)]) -> Result<(), StoreError> {
        self.step(|client| {
            for (object, counter, _) in uses {
                name("the identifier of the object", &object.0)?;
                name("a counter", counter)?;
            }
            let ids: Vec<&str> = uses.iter().map(|used| used.0.0.as_str()).collect();
            let names: Vec<&str> = uses.iter().map(|used| used.1).collect();
            let times: Vec<i64> = uses.iter().map(|used| used.2).collect();
            // One question, as the lines it goes with (`chain::add`).
            let done = client.query_typed(
                sql::ADD_USES,
                &[
                    (&tenant, Type::TEXT),
                    (&ids, Type::TEXT_ARRAY),
                    (&names, Type::TEXT_ARRAY),
                    (&times, Type::INT8_ARRAY),
                ],
            );
            done.map(drop).map_err(error)
        })
    }

    fn counted(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Vec<(String, i64)>, StoreError> {
        self.step(|client| {
            let rows = client.query(sql::USES, &[&tenant, &object.0]);
            let rows = rows.map_err(error)?;
            Ok(rows.iter().map(|row| (row.get(0), row.get(1))).collect())
        })
    }

    fn audit_of_object(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Vec<Audited>, StoreError> {
        self.step(|client| {
            let rows = client.query(sql::SELECT_AUDIT, &[&tenant, &object.0]);
            rows.map_err(error)?.iter().map(chain::audited).collect()
        })
    }

    fn commit(mut self: Box<Self>) -> Result<(), StoreError> {
        let mut client = match self.client.take() {
            Some(client) if !self.failed => client,
            // Dropping it rolls back.
            client => {
                self.client = client;
                return Err(StoreError::Aborted);
            }
        };
        match client.batch_execute("COMMIT") {
            Ok(()) => {
                self.store.give_back(client);
                Ok(())
            }
            Err(failure) => {
                // The server answered: the transaction is over and the
                // connection is good. Otherwise the connection is dropped,
                // and whether it committed is not known.
                if failure.as_db_error().is_some() {
                    self.store.give_back(client);
                }
                Err(error(failure))
            }
        }
    }
}

// --- What goes in ---------------------------------------------------------------

/// The fields of an object as the columns take them, checked.
struct Fields<'a> {
    object_type: i64,
    state: i64,
    key: Option<&'a [u8]>,
    label: Option<&'a str>,
    class: Option<&'static str>,
    format: Option<i64>,
    /// What a search asks of the object itself, in the order of
    /// [`BESIDE`]: the least number of each, if it has any.
    beside: [Option<i64>; 4],
    /// Its names, one after another, for who looks for a part of one.
    names: Option<String>,
}

/// How many characters of the names of an object are kept to look for a part of them.
const NAMES_LOOKED_IN: usize = 65_536;

/// The attributes the catalogue keeps beside the state of an object too,
/// in the columns of its second schema change, by the names the core
/// gives their rows, which are those of the specification: the dates
/// that move the state by themselves (KMIP 2.1, section 4.57; 3.0,
/// section 4.67), for a search by the state of now
/// ([`StateAt`](kmipkit_server_core::store::StateAt)), and the mask of
/// [`Search::usage`]. A search by them reads one row for each object, and
/// no attribute.
const BESIDE: [Tag; 4] = [
    Tag::ActivationDate,
    Tag::DeactivationDate,
    Tag::ProtectStopDate,
    Tag::CryptographicUsageMask,
];

impl<'a> Fields<'a> {
    fn of(tenant: &str, object: &'a Object) -> Result<Fields<'a>, StoreError> {
        name("the tenant", tenant)?;
        name("the identifier of the object", &object.id.0)?;
        name("the owner of the object", &object.owner)?;
        if let Some(KeyRef(reference)) = &object.key
            && (reference.is_empty() || reference.len() > KeyRef::MAX_BYTES)
        {
            return Err(StoreError::Invalid(format!(
                "the reference of the key has {} bytes: the contract allows from 1 to {}",
                reference.len(),
                KeyRef::MAX_BYTES
            )));
        }
        if let Some(ObjectId(label)) = &object.label {
            name("the label of the key", label)?;
        }
        if let Some(public) = &object.public {
            bytes("the public part of the object", public)?;
        }
        for attribute in &object.attributes {
            name("the name of an attribute", &attribute.name)?;
            bytes("the value of an attribute", &attribute.value)?;
            if let SearchKey::Text(key) = &attribute.key {
                text("the text of an attribute", key)?;
            }
        }
        let class = match object.class {
            None => None,
            Some(KeyClass::Symmetric) => Some("symmetric"),
            Some(KeyClass::Private) => Some("private"),
            Some(KeyClass::SecretData) => Some("secret-data"),
            Some(KeyClass::Opaque) => Some("opaque"),
            Some(_) => return Err(unknown("class of key")),
        };
        Ok(Fields {
            object_type: i64::from(object.object_type.value()),
            state: i64::from(object.state.value()),
            key: object.key.as_ref().map(|key| key.0.as_slice()),
            class,
            label: object.label.as_ref().map(|label| label.0.as_str()),
            format: object.format.map(|format| i64::from(format.value())),
            beside: BESIDE.map(|kept| {
                let of_it = object.attributes.iter().filter_map(|attribute| {
                    match (&attribute.key, attribute.name == kept.name()) {
                        (SearchKey::Number(number), true) => Some(*number),
                        _ => None,
                    }
                });
                of_it.min()
            }),
            names: names_of(object),
        })
    }
}

/// The names of an object with U+001F between them, as the schema change 16 puts them.
fn names_of(object: &Object) -> Option<String> {
    let names = object.attributes.iter().filter_map(|attribute| {
        let is_name = attribute.name == UNIQUE_NAME;
        match &attribute.key {
            SearchKey::Text(name) if is_name => Some(name.as_str()),
            _ => None,
        }
    });
    let names: Vec<_> = names.collect();
    let all = || names.join("\u{1f}").chars().take(NAMES_LOOKED_IN).collect();
    (!names.is_empty()).then(all)
}

/// The attributes of an object that was checked by [`Fields::of`].
fn insert_attributes(client: &mut Client, tenant: &str, object: &Object) -> Result<(), StoreError> {
    // shortcut: one statement per attribute, prepared again each time;
    // prepare once per connection and send them together when the
    // measurements of the server ask for it.
    for (position, attribute) in object.attributes.iter().enumerate() {
        let (text, number) = match &attribute.key {
            SearchKey::None => (None, None),
            SearchKey::Text(text) => (Some(text), None),
            SearchKey::Number(number) => (None, Some(number)),
            _ => return Err(unknown("search key")),
        };
        let added = client.execute(
            sql::INSERT_ATTRIBUTE,
            &[
                &tenant,
                &object.id.0,
                &(position as i64),
                &attribute.name,
                &attribute.value,
                &text,
                &number,
            ],
        );
        added.map_err(error)?;
    }
    Ok(())
}

/// The names of an object that no other object of its tenant may have
/// (`store`, rule 7): one row for each, whose key refuses a second. Not of
/// a name the object `had`, once: that one is not taken now.
fn insert_names(
    client: &mut Client,
    tenant: &str,
    object: &Object,
    mut had: Vec<String>,
) -> Result<(), StoreError> {
    if matches!(
        object.state.known(),
        Some(State::Destroyed | State::DestroyedCompromised)
    ) {
        return Ok(());
    }
    for attribute in &object.attributes {
        if let (UNIQUE_NAME, SearchKey::Text(name)) = (attribute.name.as_str(), &attribute.key) {
            let statement = match had.iter().position(|had| had == name) {
                Some(place) => {
                    had.swap_remove(place);
                    sql::INSERT_NAME_AGAIN
                }
                None => sql::INSERT_NAME,
            };
            client
                .execute(statement, &[&tenant, name, &object.id.0])
                .map_err(error)?;
        }
    }
    Ok(())
}

/// What a search compares with that is not in the search as PostgreSQL
/// takes it: the numbers of its states and of its type, and its page.
struct Sought {
    state_at: Option<StateSought>,
    object_type: Option<i64>,
    left_in: Option<Vec<i64>>,
    limit: i64,
    offset: i64,
}

/// The parameters of `sql::FIND_STATE_AT`, in its order.
struct StateSought {
    now: i64,
    asked: Vec<i64>,
    before: i64,
    during: i64,
    after: i64,
    protect_stop: bool,
}

impl Sought {
    fn of(search: &Search) -> Result<Sought, StoreError> {
        let number = |state: State| i64::from(state.value());
        let state_at = search.state_at.as_ref().map(|at| StateSought {
            now: at.now,
            asked: at.states.iter().copied().map(number).collect(),
            before: number(State::PreActive),
            during: number(State::Active),
            after: number(State::Deactivated),
            protect_stop: at.protect_stop,
        });
        // The states an operation may have left an object that is in the
        // state asked for now: itself, and those a date moves to it. The
        // search says them too, which is no more than `FIND_STATE_AT`
        // says and is what PostgreSQL can count on.
        let left_for = search.state_at.as_ref().map(|at| {
            let each = at.states.iter().flat_map(|state| match state {
                State::Active => vec![State::PreActive, State::Active],
                State::Deactivated => {
                    vec![State::PreActive, State::Active, State::Deactivated]
                }
                state => vec![*state],
            });
            each.collect::<Vec<_>>()
        });
        let left_in = match (&search.left_in, left_for) {
            (Some(left_in), Some(left_for)) => {
                let both = left_for.into_iter().filter(|state| left_in.contains(state));
                Some(both.collect())
            }
            (left_in, left_for) => left_in.clone().or(left_for),
        };
        Ok(Sought {
            state_at,
            object_type: search.object_type.map(|kind| i64::from(kind.value())),
            left_in: left_in.map(|states| states.into_iter().map(number).collect()),
            limit: i64::from(search.limit),
            offset: i64::try_from(search.offset).map_err(|_| unknown("offset of a search"))?,
        })
    }

    /// The statement of a search up to its last condition, and its values
    /// after the first, the tenant.
    ///
    /// It is made of the constants of sql.rs and of the numbers of its
    /// parameters. Every value is a parameter: nothing a client sent is
    /// ever part of the text, not even the name of an attribute.
    fn statement<'a>(
        &'a self,
        start: &str,
        search: &'a Search,
        values: &mut Vec<&'a (dyn ToSql + Sync)>,
    ) -> Result<String, StoreError> {
        let mut statement = start.to_owned();
        let (s, v) = (&mut statement, values);
        match &search.owners[..] {
            [owner] => {
                s.push_str(sql::FIND_OWNER);
                v.push(owner);
            }
            // shortcut: with several owners PostgreSQL reads every object
            // the search finds, to put them in order, before it answers
            // a page. No client sees the objects of several yet; when one
            // does, a search of each owner, merged.
            _ => {
                s.push_str(sql::FIND_OWNERS);
                v.push(&search.owners);
            }
        }
        self.conditions(search, s, v)?;
        Ok(statement)
    }

    /// The rest of it, after the owners: `$1` is the tenant, and `$2` whose.
    fn conditions<'a>(
        &'a self,
        search: &'a Search,
        s: &mut String,
        v: &mut Vec<&'a (dyn ToSql + Sync)>,
    ) -> Result<(), StoreError> {
        if let Some(at) = &self.state_at {
            // Right after the owners: the numbers of its parameters are
            // written in it.
            v.extend::<[&(dyn ToSql + Sync); 6]>([
                &at.now,
                &at.asked,
                &at.before,
                &at.during,
                &at.after,
                &at.protect_stop,
            ]);
            s.push_str(sql::FIND_STATE_AT);
        }
        if let Some(usage) = &search.usage {
            find_part(s, v, sql::FIND_USAGE, usage);
            find_part(s, v, sql::FIND_USAGE_IS, usage);
        }
        if let Some(id) = &search.id {
            find_part(s, v, sql::FIND_ID, &id.0);
        }
        if let Some(object_type) = &self.object_type {
            find_part(s, v, sql::FIND_TYPE, object_type);
        }
        if let Some(left_in) = &self.left_in {
            find_part(s, v, sql::FIND_LEFT_IN, left_in);
            s.push(')');
        }
        for condition in &search.conditions {
            s.push_str(sql::FIND_AND);
            find_part(s, v, sql::FIND_ATTRIBUTE, &condition.name);
            match &condition.matches {
                Match::Text(text) => find_part(s, v, sql::FIND_TEXT, text),
                Match::Number(number) => find_part(s, v, sql::FIND_NUMBER, number),
                Match::Between(from, to) => {
                    find_part(s, v, sql::FIND_FROM, from);
                    find_part(s, v, sql::FIND_TO, to);
                }
                Match::Whole(value) => find_part(s, v, sql::FIND_WHOLE, value),
                _ => return Err(unknown("kind of comparison")),
            }
            s.push(')');
        }
        for Filter { denies, by } in &search.filters {
            s.push_str(match denies {
                true => sql::FIND_NOT_THAT,
                false => sql::FIND_THAT,
            });
            filtered(by, s, v)?;
            s.push(')');
        }
        if let Some(after) = &search.after {
            find_part(s, v, sql::FIND_AFTER, &after.0);
            s.push(')');
        }
        Ok(())
    }
}

/// Adds to a search what a filter looks at, which is always true or false and never
/// unknown: it may be denied.
fn filtered<'a>(
    by: &'a By,
    s: &mut String,
    v: &mut Vec<&'a (dyn ToSql + Sync)>,
) -> Result<(), StoreError> {
    let any = |s: &mut String, v: &mut Vec<&'a (dyn ToSql + Sync)>, is, value| {
        find_part(s, v, is, value);
        s.push(')');
    };
    let parts = |s: &mut String, v: &mut Vec<&'a (dyn ToSql + Sync)>, has, all: &'a [String]| {
        s.push_str(sql::FIND_NONE);
        for part in all {
            find_part(s, v, has, part);
            s.push_str(sql::FIND_PART_END);
        }
    };
    match by {
        By::Text(texts) => {
            parts(s, v, sql::FIND_ID_HAS, texts);
            s.push_str(sql::FIND_OR);
            s.push_str(sql::FIND_IF_NAMED);
            parts(s, v, sql::FIND_NAMES_HAVE, texts);
            s.push(')');
        }
        By::Id(Texts::Are(texts)) => any(s, v, sql::FIND_ID_IS, texts),
        By::Id(Texts::Have(texts)) => parts(s, v, sql::FIND_ID_HAS, texts),
        By::Owner(Texts::Are(texts)) => any(s, v, sql::FIND_OWNER_IS, texts),
        By::Owner(Texts::Have(texts)) => parts(s, v, sql::FIND_OWNER_HAS, texts),
        By::ObjectType(types) => any(s, v, sql::FIND_TYPE_IS, types),
        By::Usage(masks) => {
            find_part(s, v, sql::FIND_BITS, masks);
            s.push_str(sql::FIND_BITS_ARE);
        }
        By::Has(name) => {
            s.push_str(sql::FIND_NEVER_OR);
            any(s, v, sql::FIND_ATTRIBUTE, name);
        }
        // The names are in the row of the object too.
        By::AttributeText(name, Texts::Have(texts)) if name == UNIQUE_NAME => {
            s.push_str(sql::FIND_IF_NAMED);
            parts(s, v, sql::FIND_NAMES_HAVE, texts);
            s.push(')');
        }
        By::AttributeText(name, texts) => {
            s.push_str(sql::FIND_NEVER_OR);
            find_part(s, v, sql::FIND_ATTRIBUTE, name);
            match texts {
                Texts::Are(texts) => {
                    find_part(s, v, sql::FIND_TEXTS, texts);
                    s.push_str(sql::FIND_TEXTS_END);
                }
                Texts::Have(texts) => {
                    s.push_str(sql::FIND_THAT);
                    parts(s, v, sql::FIND_TEXT_HAS, texts);
                    s.push(')');
                }
            }
            s.push(')');
        }
        By::AttributeNumber(name, numbers) => {
            s.push_str(sql::FIND_NEVER_OR);
            find_part(s, v, sql::FIND_ATTRIBUTE, name);
            any(s, v, sql::FIND_NUMBERS, numbers);
            s.push(')');
        }
        By::AttributeBetween(name, from, to) => {
            s.push_str(sql::FIND_NEVER_OR);
            find_part(s, v, sql::FIND_ATTRIBUTE, name);
            find_part(s, v, sql::FIND_FROM, from);
            find_part(s, v, sql::FIND_TO, to);
            s.push(')');
        }
        _ => return Err(unknown("kind of filter")),
    }
    Ok(())
}

/// Adds to a search a constant of sql.rs, the value it compares with, and
/// the number of the parameter that value is.
fn find_part<'a>(
    statement: &mut String,
    values: &mut Vec<&'a (dyn ToSql + Sync)>,
    part: &str,
    value: &'a (dyn ToSql + Sync),
) {
    values.push(value);
    statement.push_str(part);
    statement.push_str(&values.len().to_string());
}

/// A text that is in an index: not empty and not long.
fn name(what: &str, value: &str) -> Result<(), StoreError> {
    if value.is_empty() {
        return Err(StoreError::Invalid(format!("{what} is empty")));
    }
    within(what, value, MAX_NAME_BYTES)
}

/// A text of so many bytes at most.
fn within(what: &str, value: &str, most: usize) -> Result<(), StoreError> {
    if value.len() > most {
        return Err(StoreError::Invalid(format!(
            "{what} has {} bytes: at most {most}",
            value.len()
        )));
    }
    text(what, value)
}

/// Any text: without the zero byte, which KMIP allows and no text of
/// PostgreSQL can hold, and not over the limit.
fn text(what: &str, value: &str) -> Result<(), StoreError> {
    if value.contains('\0') {
        return Err(StoreError::Invalid(format!(
            "{what} has the character U+0000, which PostgreSQL cannot hold in a text"
        )));
    }
    bytes(what, value.as_bytes())
}

/// A binary value: any bytes, not over the limit.
fn bytes(what: &str, value: &[u8]) -> Result<(), StoreError> {
    if value.len() > MAX_VALUE_BYTES {
        return Err(StoreError::Invalid(format!(
            "{what} has {} bytes: at most {MAX_VALUE_BYTES}",
            value.len()
        )));
    }
    Ok(())
}

fn milliseconds(wait: Duration) -> Result<i64, StoreError> {
    if wait > MAX_WAIT {
        return Err(StoreError::Invalid(
            "a wait of the journal of more than a hundred years".to_owned(),
        ));
    }
    Ok(wait.as_millis() as i64)
}

/// The version a change read, as the column has it. One that no row can
/// have matches none, which is the right answer.
fn read_version(version: u64) -> i64 {
    i64::try_from(version).unwrap_or(-1)
}

fn kind_text(kind: JournalKind) -> Result<&'static str, StoreError> {
    Ok(match kind {
        JournalKind::Create => "create",
        JournalKind::Import => "import",
        JournalKind::Destroy => "destroy",
        JournalKind::State => "state",
        JournalKind::Attributes => "attributes",
        JournalKind::Replace => "replace",
        _ => return Err(unknown("kind of operation")),
    })
}

/// A value of the core that is newer than the schema of this package.
fn unknown(what: &str) -> StoreError {
    StoreError::Invalid(format!("a {what} this catalogue does not know yet"))
}

// --- What comes out -------------------------------------------------------------

pub(crate) fn get<'a, T: postgres::types::FromSql<'a>>(
    row: &'a Row,
    column: usize,
) -> Result<T, StoreError> {
    row.try_get(column).map_err(|_| shape())
}

/// A row that is not as this package writes them.
pub(crate) fn shape() -> StoreError {
    StoreError::Unavailable("a row of the catalogue is not as this program writes them".to_owned())
}

pub(crate) fn unsigned(number: i64) -> Result<u64, StoreError> {
    u64::try_from(number).map_err(|_| shape())
}

fn enumerated<T: kmipkit::spec::Enumeration>(number: i64) -> Result<Enumerated<T>, StoreError> {
    u32::try_from(number)
        .map(Enumerated::from_value)
        .map_err(|_| shape())
}

fn class_of(text: &str) -> Result<KeyClass, StoreError> {
    Ok(match text {
        "symmetric" => KeyClass::Symmetric,
        "private" => KeyClass::Private,
        "secret-data" => KeyClass::SecretData,
        "opaque" => KeyClass::Opaque,
        _ => return Err(shape()),
    })
}

fn attribute(row: &Row) -> Result<Attribute, StoreError> {
    let key = match (get::<Option<String>>(row, 2)?, get::<Option<i64>>(row, 3)?) {
        (None, None) => SearchKey::None,
        (Some(text), None) => SearchKey::Text(text),
        (None, Some(number)) => SearchKey::Number(number),
        (Some(_), Some(_)) => return Err(shape()),
    };
    Ok(Attribute {
        name: get(row, 0)?,
        value: get(row, 1)?,
        key,
    })
}

/// The tenant of an object and its identifier, the first two columns.
fn in_tenant(row: &Row) -> Result<InTenant, StoreError> {
    Ok((get(row, 0)?, ObjectId(get(row, 1)?)))
}

fn journal_entry(row: &Row) -> Result<JournalEntry, StoreError> {
    let kind = match get::<&str>(row, 3)? {
        "create" => JournalKind::Create,
        "import" => JournalKind::Import,
        "destroy" => JournalKind::Destroy,
        "state" => JournalKind::State,
        "attributes" => JournalKind::Attributes,
        "replace" => JournalKind::Replace,
        _ => return Err(shape()),
    };
    let ago = |column| -> Result<Duration, StoreError> {
        Ok(Duration::from_millis(
            get::<i64>(row, column)?.max(0).unsigned_abs(),
        ))
    };
    Ok(JournalEntry {
        id: JournalId(get(row, 0)?),
        tenant: get(row, 1)?,
        object: ObjectId(get(row, 2)?),
        kind,
        attempts: u32::try_from(get::<i64>(row, 4)?).map_err(|_| shape())?,
        last_error: get(row, 5)?,
        open_for: ago(6)?,
        due_in: ago(7)?,
        label: get::<Option<String>>(row, 8)?.map(ObjectId),
        due_at: get(row, 9)?,
        key: get::<Option<Vec<u8>>>(row, 10)?.map(KeyRef),
        opened_at: get(row, 11)?,
    })
}

// --- Errors ---------------------------------------------------------------------

/// An error of PostgreSQL, as the core understands it.
pub(crate) fn error(failure: postgres::Error) -> StoreError {
    let Some(database) = failure.as_db_error() else {
        return unavailable(failure);
    };
    let code = database.code();
    if *code == SqlState::T_R_SERIALIZATION_FAILURE || *code == SqlState::T_R_DEADLOCK_DETECTED {
        // Another transaction changed what this one read or wrote.
        return StoreError::Conflict;
    }
    if *code == SqlState::FOREIGN_KEY_VIOLATION && database.constraint() == Some("counters_object")
    {
        // The object was removed while its use was counted.
        return StoreError::Conflict;
    }
    if *code == SqlState::UNIQUE_VIOLATION {
        match database.constraint() {
            Some("objects_tenant_id" | "tenants_name") => return StoreError::AlreadyExists,
            Some("journal_one_open") => return StoreError::Busy,
            Some("names_unique") => return StoreError::NameTaken,
            _ => {}
        }
    }
    if *code == SqlState::CHARACTER_NOT_IN_REPERTOIRE {
        // The zero byte in a text that is only compared, such as the
        // identifier of an object to read: what is stored is checked
        // before it is sent.
        return StoreError::Invalid(
            "a text with the character U+0000, which PostgreSQL cannot hold".to_owned(),
        );
    }
    unavailable(failure)
}

fn fact(client: &mut Client, tenant: &str, hash: &str) -> Result<KeyFact, StoreError> {
    let row = client.query_opt(sql::KEY_FACT, &[&tenant, &hash]);
    Ok(row.map_err(error)?.map_or_else(KeyFact::default, |row| {
        let half: Option<i16> = row.get(0);
        KeyFact {
            half: half.map(|half| match half {
                1 => Half::Private,
                _ => Half::Trusted,
            }),
            revoked: row.get(1),
            made_for: row.get(2),
        }
    }))
}

/// Remembers what an object says of its key ([`Object::remembered`]), before it is written.
/// **Every object goes through here**, whatever the operation, so this is where a private
/// key is refused if its public half is or was trusted, and the other way round.
fn remember(
    client: &mut Client,
    tenant: &str,
    object: &Object,
    is_new: bool,
) -> Result<(), StoreError> {
    for said in object.remembered() {
        let had = fact(client, tenant, &said.hash)?;
        let is_other = |half| had.half.is_some_and(|had| had != half);
        if let Some(half) = said.half.filter(|half| is_other(*half)) {
            // One that was there before anybody remembered is changed and destroyed as
            // ever. What it does not do is open anything.
            let key: [&(dyn ToSql + Sync); 3] = [&tenant, &object.id.0, &said.hash];
            let was_there = half == Half::Private && !is_new && {
                let found = client.query_opt(sql::IS_THAT_PRIVATE_KEY, &key);
                found.map_err(error)?.is_some()
            };
            if !was_there {
                return Err(StoreError::OtherHalf);
            }
        }
        let mut owner_has = |kind: ObjectType, states: Option<&[i64]>| {
            let kind = i64::from(Enumerated::from(kind).value());
            let key: [&(dyn ToSql + Sync); 5] =
                [&tenant, &object.owner, &said.hash, &kind, &states];
            let found = client.query_opt(sql::OWNER_HAS_HALF, &key);
            Ok::<_, StoreError>(found.map_err(error)?.is_some())
        };
        // The word of who has the public key alone ends the certificates of nobody.
        let revoked = match object.object_type.known() {
            _ if had.revoked => true,
            Some(ObjectType::PublicKey) => said.revoked && owner_has(ObjectType::PrivateKey, None)?,
            // Whichever came first, and also of what is in the place of another object.
            Some(ObjectType::PrivateKey) if !said.revoked => {
                let states = [State::Compromised, State::DestroyedCompromised];
                let states = states.map(|state| i64::from(Enumerated::from(state).value()));
                owner_has(ObjectType::PublicKey, Some(&states))?
            }
            _ => said.revoked,
        };
        let now = KeyFact {
            half: had.half.or(said.half),
            revoked,
            made_for: had.made_for.clone(),
        };
        if now != had {
            let half = now.half.map(|half| match half {
                Half::Private => 1_i16,
                Half::Trusted => 2,
            });
            client
                .execute(sql::REMEMBER, &[&tenant, &said.hash, &half, &now.revoked])
                .map_err(error)?;
        }
    }
    Ok(())
}

/// Why a change touched no row: the row is not there for this tenant, or
/// it is there and is not as the change read it.
fn why_not(client: &mut Client, exists: &str, key: &[&(dyn ToSql + Sync)]) -> StoreError {
    match client.query_opt(exists, key) {
        Ok(Some(_)) => StoreError::Conflict,
        Ok(None) => StoreError::NotFound,
        Err(failure) => error(failure),
    }
}

#[cfg(test)]
mod tests {
    use kmipkit_server_core::store::{Condition, DEFAULT_TENANT};

    use super::*;
    use crate::testing::TestCatalogue;

    /// How many pages PostgreSQL reads to find what a client asks for is the same
    /// whatever another tenant has with the same texts and the same identifier:
    /// neither the answer nor the time it takes says anything of it (decision
    /// 0089).
    #[test]
    fn a_request_reads_nothing_of_another_tenant() {
        let catalogue = TestCatalogue::new();
        let store = catalogue.open("software").expect("a catalogue");
        let mut client = catalogue.client();
        let search = Search {
            owners: vec!["app".to_owned()],
            conditions: vec![Condition {
                name: "Comment".to_owned(),
                matches: Match::Text("payroll".to_owned()),
            }],
            limit: 10,
            ..Search::default()
        };
        let sought = Sought::of(&search).expect("a search");
        let mut pages = || -> i64 {
            client.batch_execute("ANALYZE").expect("counted");
            let tenant = "acme";
            let mut values: Vec<&(dyn ToSql + Sync)> = vec![&tenant];
            let find = sought.statement(sql::FIND, &search, &mut values);
            let find = find.expect("a statement") + sql::FIND_ORDER;
            let id = "0";
            let mut read = 0;
            for (statement, values) in [
                (find.as_str(), &values[..]),
                (sql::SELECT_OBJECT, &[&tenant, &id]),
                (sql::SELECT_ATTRIBUTES, &[&tenant, &id]),
                (sql::JOURNAL_OPEN_ON, &[&tenant, &id]),
            ] {
                let plan = format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) {statement}");
                let plan = client.query(&plan, values).expect("a plan");
                // The first line that has them is of the whole statement.
                let mut lines = plan.iter().map(|row| row.get::<_, String>(0));
                let pages = lines.find(|line| line.trim().starts_with("Buffers: "));
                let pages = pages.unwrap_or_default();
                let words = pages.split(['=', ' ']);
                read += words
                    .filter_map(|word| word.parse::<i64>().ok())
                    .sum::<i64>();
            }
            read
        };
        let before = pages();
        let mut transaction = store.begin().expect("begin");
        for number in 0..1500 {
            let object = Object {
                id: ObjectId(number.to_string()),
                object_type: Enumerated::Known(kmipkit::spec::ObjectType::SymmetricKey),
                state: Enumerated::Known(State::PreActive),
                owner: "app".to_owned(),
                key: None,
                class: None,
                format: None,
                public: None,
                label: None,
                attributes: vec![Attribute {
                    name: "Comment".to_owned(),
                    value: Vec::new(),
                    key: SearchKey::Text("payroll".to_owned()),
                }],
            };
            let kind = JournalKind::State;
            transaction
                .insert_object(DEFAULT_TENANT, &object)
                .and_then(|()| {
                    let minute = Duration::from_secs(60);
                    transaction.journal_open(DEFAULT_TENANT, &object.id, None, kind, minute)
                })
                .expect("an object of another");
        }
        transaction.commit().expect("saved");
        let after = pages();
        // An index is deeper with more rows: some pages, and not one a row.
        assert!(
            after <= before + 24,
            "{before} pages before and {after} after"
        );
    }

    /// The second schema change fills the four columns from the
    /// attributes of these very names.
    #[test]
    fn the_columns_of_the_schema_are_filled_as_the_store_writes_them() {
        let change = include_str!("../migrations/0002_search.sql");
        for date in BESIDE {
            let named = format!("a.name = '{}')", date.name());
            assert_eq!(change.matches(&named).count(), 1, "{named}");
        }
    }
}
