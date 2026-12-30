# The catalogue

The catalogue is what the server knows about every object: its identity,
its attributes, its state, and the reference of the plugin to its key.
With it go the audit trail and the journal of operations that are not
finished. It is always PostgreSQL
([decision 0005](decisions/0005-always-postgresql-behind-store.md)).

This page describes the catalogue. How the core uses its journal is in
[`journal.md`](journal.md).

## Two packages

- **`kmipkit-server-core`, module `store`**: the interface. Two traits:
  `Store`, the catalogue, and `Transaction`, one change to it. The core
  speaks to them and never writes SQL.
- **`kmipkit-server-postgres`**: `PgStore`, the interface on PostgreSQL,
  with the tables and their changes. No other package depends on a
  database.

The exact text of the interface is in the code:
`cargo doc --no-deps -p kmipkit-server-core --features testing --open`.

## What the interface promises

1. **All or nothing.** What a transaction writes is saved when it
   commits, together, or not at all. The object, its audit line and the
   row of the journal go in one transaction.
2. **A step that fails ends the transaction.** After an error, every
   other call answers `Aborted`, the commit too. Code that forgets to
   look at an error cannot save half a change.
3. **Nothing is overwritten in silence.** An object has a version. A
   change names the version it read, and is refused with `Conflict` if
   the object changed since. Transactions are serializable: two that
   check a rule and then write cannot both commit
   ([decision 0012](decisions/0012-serializable-transactions-and-a-version-per-object.md)).
   `Conflict` is ordinary: the transaction is tried again, after a wait
   that grows from a millisecond. The wait matters: while the
   transaction that won is finishing its commit, PostgreSQL answers the
   one that lost with a serialization failure as many times as it asks.
   **Two changes that have nothing in common lose to each other too**, because
   PostgreSQL knows what was read by whole pages of an index: any two creations
   at once, above all on a small catalogue. So a change that lost keeps the
   others waiting until it is over, those of [another node](nodes.md) too, and those
   that only read do not wait ([`performance.md`](performance.md#many-creations-at-once)).
4. **A query names its [tenant](tenants.md).** It is the first argument of every
   method that a request of a client uses. What belongs to another tenant is not
   there, and its identifiers and names are free. The methods with no tenant are of
   the server's own tasks and of its operator.
5. **A value is stored whole or refused.** See "Sizes and shapes".
6. **A catalogue belongs to one plugin**
   ([decision 0007](decisions/0007-one-server-one-plugin.md)). It is
   opened with the name of the plugin, and the first opening writes it
   down. With another name it does not open.
7. **A name is of one object.** The attribute rows called `Name` of
   an object that is not destroyed are its names, and no other such
   object of the tenant has the same text: `insert_object` and
   `replace_object` answer `NameTaken`, and the database is who decides,
   with a constraint, so that two transactions at once cannot both pass
   ([decision 0022](decisions/0022-the-attributes-one-at-a-time.md)).
   `name_taken` is a look, for whoever wants to know before it does
   something costly.

8. **Nothing is added to a tenant that is not there.** `insert_object`, and
   `journal_open` of a creation, answer `NoTenant` if nobody added it or it was
   closed: the statement itself asks it
   ([decision 0089](decisions/0089-tenants.md)).

9. **A tenant has one half of a key.** `insert_object` and `replace_object` write in `key_facts` what the object says of its key, and answer `OtherHalf` to a private key whose public
   half is or was trusted, and the other way round ([decision 0118](decisions/0118-what-is-held-of-keys-and-certificates-that-went-out.md)).

| Part of `Transaction` | For |
|---|---|
| `insert_object`, `object`, `replace_object`, `delete_object` | Creating, reading, changing and removing an object with its attributes |
| `name_taken` | Whether an object that is not destroyed has a name |
| `key_fact`, `made_for` | What the tenant remembers of a key: rule 9 |
| `find_objects`, `count_objects` | *Locate*: a page of the objects a search asks for, the newest first, and how many there are, counted up to a number |
| `find_of_every_client`, `count_of_every_client`, `those_of_every_client`, `groups_of_every_client` | The same for the [web console](console.md): whoever the client is that has them, and which of some identifiers are there, of an object or of a group of users. No operation of KMIP asks for it |
| `journal_open`, `journal_close`, `journal_retry`, `journal_open_on`, `journal_due_all_tenants` | The journal: an operation that goes to the backend, and the task that finishes or undoes what was left |
| `audit`, `audit_of_object` | The audit trail |
| `add_tenant`, `close_tenant`, `forget_objects` | The tenants, for the operator |
| `labelled`, `identified`, `object_of_key` | Whose a key of the backend is, in all the tenants |
| `commit` | Saving all of it |

`Store` has four methods more, apart from any transaction, for the chain of the
audit trail: `chain_audit` gives their places to the lines that have none,
`audit_head` and `audit_chained` read it, and `audit_sent` notes up to where it
was sent out ([`audit.md`](audit.md),
[decision 0063](decisions/0063-the-chain-of-the-audit-trail.md)). Their
transactions are not serializable, so no request loses to them. Nor are those of
two more, for the comparison with the backend ([`compare.md`](compare.md)):
`objects_with_key`, a page of the objects that have a key, and `known_keys`,
which of some references are of an object. And `restored` says why the catalogue
is a copy that was restored, if it is; `accept_restored`, of `Transaction`,
takes it as good ([`backup.md`](backup.md),
[decision 0068](decisions/0068-a-catalogue-that-was-restored.md)).
`journal_open_all_tenants` is a page of what is open in the journal, for the
[web console](console.md).

## The tables

They are in one schema of a database, `kmipkit` unless told. The file
[`0001_catalogue.sql`](../server/kmipkit-server-postgres/migrations/0001_catalogue.sql)
has them with their comments,
[`0002_search.sql`](../server/kmipkit-server-postgres/migrations/0002_search.sql)
what a search needs,
[`0003_names.sql`](../server/kmipkit-server-postgres/migrations/0003_names.sql)
the names,
[`0004_audit_user.sql`](../server/kmipkit-server-postgres/migrations/0004_audit_user.sql)
the user of an audit line,
[`0005_audit_chain.sql`](../server/kmipkit-server-postgres/migrations/0005_audit_chain.sql)
the chain of the audit trail,
[`0006_compare.sql`](../server/kmipkit-server-postgres/migrations/0006_compare.sql)
an index of the references, to compare with the backend,
[`0007_import.sql`](../server/kmipkit-server-postgres/migrations/0007_import.sql)
the label of a key that was imported,
[`0008_home.sql`](../server/kmipkit-server-postgres/migrations/0008_home.sql)
the place it is in,
[`0009_counters.sql`](../server/kmipkit-server-postgres/migrations/0009_counters.sql)
the counters of the uses of a key, which it fills from the audit trail: it reads the
whole of it once,
[`0010_audit_door.sql`](../server/kmipkit-server-postgres/migrations/0010_audit_door.sql)
the door of an audit line,
[`0011_tickets.sql`](../server/kmipkit-server-postgres/migrations/0011_tickets.sql)
the tickets of *Login*,
[`0012_changes.sql`](../server/kmipkit-server-postgres/migrations/0012_changes.sql)
what is told to who listens,
[`0013_backend.sql`](../server/kmipkit-server-postgres/migrations/0013_backend.sql)
the backend the keys are in,
[`0014_journal_key.sql`](../server/kmipkit-server-postgres/migrations/0014_journal_key.sql)
the key that a row of the journal is to destroy,
[`0015_tenants.sql`](../server/kmipkit-server-postgres/migrations/0015_tenants.sql)
the tenants, with what makes the identifiers and the texts of each its own, and
[`0016_names_to_look_in.sql`](../server/kmipkit-server-postgres/migrations/0016_names_to_look_in.sql)
the names of an object in its own row, for who looks for a part of one.

| Table | What it holds |
|---|---|
| `meta` | One row: the name of the plugin the catalogue was made with, the backend its keys are in, if the plugin says it ([`configuration.md`](configuration.md#the-backend-of-a-catalogue)), and the place it was last accepted in, to know a copy that was restored ([`backup.md`](backup.md)) |
| `tenants` | One row per [tenant](tenants.md), with `default`: its name, when it was added and, if it is being removed or was, since when. No row is ever taken out |
| `objects` | One row per object: identifier, tenant, version, type, state, owner, the reference of the plugin, the label of its key if it is another than the identifier, the class of the key, the format it was registered in, its public part, and what a search asks of the object itself: the three dates that move its state, its usage mask, and its names in small letters |
| `attributes` | One row per value of an attribute: its name, the whole value as the core encodes it, and what a search compares, a text or a number |
| `names` | One row per name of an object that is not destroyed: the tenant, the SHA-256 of the text, and the object. The tenant and the hash are its primary key, which is what makes a name unique. The text itself is in `attributes` |
| `key_facts` | One row per key of a pair, per certificate signed here that was revoked and per base that derived: the tenant and a hash, which are its primary key, and what is known. No row names an object nor a client, and none is ever removed |
| `counters` | One row per object and counter that is not zero: how many times a key was used ([`objects.md`](objects.md#the-counters)). It goes with the object |
| `tickets` | One row per ticket of *Login* that is good, or was a short time ago: the SHA-256 of its value, its client, its user, and until when ([`configuration.md`](configuration.md#tickets)). Never the value |
| `changes` | One row per object that a transaction changed, for ten to twenty minutes: the number of the transaction, the object, the names of the attributes that changed, and the object it replaces. For [who listens](objects.md#a-client-that-listens). Never a value of an attribute |
| `journal` | One row per operation that changes something in the backend: the object, the label of the key if it is another, the kind, the phase (`open`, `done`, `failed`, `undone`), the attempts, the last error, when it was opened and when it is due |
| `audit` | One row per line: when, the number of the request, the tenant, the client, the user of KMIP if it gave one ([decision 0062](decisions/0062-the-identity-of-the-clients.md)), the door it came by and its encoding ([decision 0077](decisions/0077-kmip-over-https.md)), the operation, the object, the outcome, and its hash. Rows are added, and changed once: a moment later each gets its place in the chain and the hash of the chain there |
| `audit_chain` | One row: where the chain ends, up to where it was sent out, and which key it was begun with, told by a hash that says nothing of the key |
| `schema_migrations` | Which schema changes have been applied |

- **The identifier of an object is unique in its tenant.** The server makes it at
  random, and then it is also the label of the key in the backend, except
  of an object that was imported: the client chose its identifier, and the
  server the label, which is `key_label`
  ([decision 0065](decisions/0065-import-and-export.md)). To look for the key of
  an object in the backend by hand, look for `coalesce(key_label, id)`.
- **The catalogue does not understand attributes.** The core names them
  and encodes their values in one form for KMIP 2.0, 2.1 and 3.0: the
  name the specification gives the attribute, and its whole item in TTLV
  as KMIP 2.1 writes it ([`objects.md`](objects.md),
  [decision 0018](decisions/0018-attributes-in-one-form-and-a-state-that-is-counted.md)).
  *Unique Identifier*, *Object Type* and *State* are columns of `objects`
  and have no row.
- **The column `state` is the state the last operation left.** A date
  that has come since may have moved it: the core counts that when it is
  asked, and writes nothing. A search by the state of now counts it the
  same way, in the statement, from the three dates the row has beside
  the state: `activation_date`, `deactivation_date` and
  `protect_stop_date`. The row has the *Cryptographic Usage Mask* too,
  `usage_mask`, which a search asks some bits of. The store writes the
  four whenever it writes the object, the least number of its attributes
  of each of those names: all it knows of the attributes it keeps.
- **A date is a number**, as KMIP counts it. Every date KMIP can write
  fits, which is not true of the date type of PostgreSQL.
- **The journal has one open row per object.** A second operation on the
  same object is told `Busy`, and not one on the object of another tenant with
  that identifier.
- **A row of the journal is due at a time.** Until then it belongs to the
  request that opened it. After that, the task of a server takes it
  (`journal_take`), and it is of that one until another time. An
  attempt that settles nothing (`journal_retry`) counts, keeps its reason
  and sets when to look again: a backend that says "no such key" right
  after a call whose outcome nobody knows may still create it, so the
  server looks again for as long as it decides, and the row says how long
  it has been open.
- **Removing an object** removes its attributes. Its audit lines and its
  rows of the journal stay.

How the tables change is
[decision 0011](decisions/0011-how-the-schema-changes.md): numbered SQL
files inside the program, applied when the server starts. A catalogue
changed by a newer server does not open with an older one. Two servers
that start at once change the schema one after the other. A server does not change it
while others that run use it: it says how many there are, and does not start
([`nodes.md`](nodes.md#updating-the-nodes)).

**The server needs its own sessions of PostgreSQL**: not through a pooler that shares
them, as PgBouncer does in transaction or statement mode. It keeps a lock for as long
as each connection lasts, by which the others know that it is running.

## Key material

The catalogue holds no key material of the server's own, at this stage or
by this interface. What it holds of a key is the reference of the plugin,
which only the plugin understands. A plugin that keeps its keys inside
the reference, as the software plugin does, wraps them itself before the
server sees them: what reaches the table is already wrapped. Secret data
and opaque objects go to the plugin too.

The column `public_part` is the object as KMIP 2.1 writes it, in TTLV,
**without its secret**: its type, its format, the algorithm and the
length it came with. A public key and a certificate have nothing secret
and are whole there, in the clear. The core writes it and reads it
([`objects.md`](objects.md), "What an object is made of"); a destroyed
object has none.

**One row has something else there: the credential of a user that KMIP made**
([decision 0070](decisions/0070-users-made-by-kmip.md)). Of a password it is its
salted hash, the text the configuration file has of a user that is written in
it, and never the password. Whoever reads the table, or a copy of it, can try to
guess the password on a machine of their own: keep both as that file is kept.
*Destroy* takes the hash out of the row, and not out of the copies made before.
These users, their groups and credentials are rows of `objects` whose owner is
`(users) ` and the name of the client. No client can have such a name.

A reference is still not shown: no error and no log holds one.

## A search

`find_objects` takes a `Search`
([decision 0021](decisions/0021-locate-a-search-in-the-catalogue.md)):

- **Whose.** The objects of the owners it names, and no other, found or
  counted. A search that names no owner finds nothing.
- **What.** Any of: this very object; a type; the states the last
  operation may have left; the state of now (`StateAt`); the bits its
  usage mask must have, and an object with no mask is not found by it, not
  even by a mask of no bits; and a condition for each attribute, on its text,
  on its number (equal, or between two) or on its whole value.
- **How many.** A limit, always, and how many of the first to leave out.
  The order is that of creation, the most recent first, and no two
  objects share a place in it: pages do not overlap.

**The list of the web console asks for more** ([decision 0106](decisions/0106-a-list-that-is-filtered-and-looks-by-itself.md)): `filters`, each of
which finds what it says or, denied, all the rest. A part of a name is looked for in `names_lower`, which has the names of the object one after
another, in small letters: the first 65,536 characters of them. No *Locate* asks for one.

`count_objects` counts what the same search finds, whatever its page, and
stops at the number it is given.

How long it takes with a million objects is in the decision, and
`tests/big.rs` of `kmipkit-server-postgres` measures it again:

```bash
cargo test -p kmipkit-server-postgres --test big -- --ignored --nocapture
```

## Sizes and shapes

A value is stored exactly as given, or refused with an error that says
what and why (`Invalid`). Nothing is cut or changed.

| Value | Stored | Refused |
|---|---|---|
| Identifier, tenant, owner, client, operation, user, name of an attribute | Any Unicode, from 1 to 1024 bytes | Empty, longer, or with the character U+0000 |
| Outcome of an audit line | Any Unicode, up to 64 KiB | Longer, or with U+0000 |
| Text a search compares, error of the journal | Any Unicode, up to 64 MiB | Longer, or with U+0000 |
| Value of an attribute, public part | Any bytes, up to 64 MiB | Longer |
| Number a search compares, a date among them | Any 64-bit number | Nothing |
| Reference of a key | From 1 byte to 64 KiB, as the contract says | Empty, or longer |
| Wait of the journal | Up to a hundred years | Longer |

U+0000 is valid in a text of KMIP, and no text of PostgreSQL can hold it.
The database must be encoded in UTF8, or the catalogue does not open.

## SQL

No statement is built from text that comes from outside. The statements
of requests are constants in one file,
[`sql.rs`](../server/kmipkit-server-postgres/src/sql.rs), and values
travel apart, as parameters. The search is put together from those
constants and the numbers of its parameters: the name of an attribute a
client searches by is a parameter too. The one name written inside
a statement is the schema, a setting of the operator, checked first:
lower-case letters, digits and `_`.

## Settings

The operator writes them in the block `catalogue` of the configuration
file: [`configuration.md`](configuration.md) has each with its default.
In the code they are the fields of `PostgresConfig`. The password is in a
file of its own, and is never written to a log or an error.

**TLS.** The connection is over TLS 1.2 or later, with the certificate of
the server and the name in it checked, unless the server is local. Local
is a Unix socket, or a loopback address written as an address:
`127.0.0.1`, `::1`. A name is never local, `localhost` included. No
setting turns TLS off for a server that is not local.

**Connections.** A transaction takes one for as long as it lasts, so
there are as many as transactions at once: at most one per thread of the
server that is using the catalogue.

**PostgreSQL 18 or later**
([decision 0010](decisions/0010-postgresql-18-and-the-postgres-crate.md)).

## Running the tests

The tests of the catalogue need a PostgreSQL and do not start one. They
read where it is from the variable `KMIPKIT_SERVER_TEST_POSTGRES`.
Without it they **fail**, and say what to do: they are not skipped. The
other tests of the workspace need no database.

```bash
eval "$(scripts/test-postgres.sh start)"
cargo test --workspace
scripts/test-postgres.sh stop
```

`start` needs Docker and `openssl`. It runs the official image of
PostgreSQL 18.7, pinned by its digest, in a container named
`kmipkit-server-test-postgres`:

- it listens on `127.0.0.1`, port 15432 (another with
  `KMIPKIT_SERVER_TEST_POSTGRES_PORT`);
- its password is made for the run, and is in the variable;
- it has 512 MiB of memory at most;
- it has TLS on, with a certificate for `localhost` made in the
  container, for the test that reaches it by name;
- its data is in the container and goes with it at `stop`.

Each test makes a schema with a name of its own and removes it at the
end, so the tests run at once. Continuous integration runs the same
script.

The tests of [a copy and its restore](backup.md) run the `pg_dump` and
`pg_restore` that are beside PostgreSQL. `KMIPKIT_SERVER_TEST_POSTGRES_TOOLS`,
which `start` sets too, is what goes before their names, such as
`docker exec --interactive <container>`.

Another PostgreSQL works too: give its URL in the variable,
`postgresql://user:password@host:port/database`. The role must be able to
create schemas and databases, and the TLS test needs what the script sets up.

### For a test of another package

With the feature `testing`:

- `kmipkit_server_postgres::testing::TestCatalogue` is an empty catalogue
  of its own for one test.
- `kmipkit_server_core::store::FailingStore` wraps a store and fails the
  write it is told to, counting from 1, the commit included. What it
  leaves is what a real failure leaves. It can also save a commit and
  answer that it failed, which is a commit cut half way, and take the
  catalogue away.
- `kmipkit_server_core::store::battery` is the battery every store
  passes, and `store_battery!` makes one test of each of its checks.
  Another database enters by passing it.

## What it does not do yet

- No report of the journal: rows that failed are in the table and nothing
  lists them.
- No index for a search by a state, a type or a mask that few objects
  have: it reads every object of the owner.
- A search of the objects of several owners reads all it finds before it
  answers a page.
- A statement is prepared each time it runs.
- No limit to how long a request may keep the database: each statement has one
  (`catalogue.statement_timeout_seconds`), and a request may have 64 items.
- No certificate of its own for the server to show PostgreSQL.
- Nothing stops who administers the database from changing a row. In the audit
  trail it can be found ([`audit.md`](audit.md)); in the other tables it
  cannot.
- The audit trail only grows: a line that is taken out breaks its chain.
