//! Every statement a request runs, as a constant.
//!
//! Two rules, and the tests below hold them:
//!
//! - No statement is built from text that comes from outside. Values travel
//!   as parameters (`$1`, `$2`...), apart from the statement. The one
//!   statement that is put together, the search, joins the constants of
//!   this file and the numbers of its own parameters. No text of a client
//!   is ever part of it: the name of an attribute is a parameter too.
//! - Every statement names the tenant, as its first parameter. Those
//!   that do not are for the server's own tasks and for its operator, and
//!   their names end in `ALL_TENANTS`.

pub(crate) const BEGIN: &str = "BEGIN ISOLATION LEVEL SERIALIZABLE";

/// Right after [`BEGIN`], for a change that lost: one at a time among all the
/// servers of the catalogue. It is a lock on a table, which nothing else takes
/// like this, and not an advisory lock: `LOCK` is the one way to wait before a
/// serializable transaction sees the catalogue, and what it saw before its
/// turn would make it lose again.
pub(crate) const BEGIN_TURN: &str = "\
    SET LOCAL lock_timeout = '5s'; \
    LOCK TABLE meta IN SHARE UPDATE EXCLUSIVE MODE; \
    SET LOCAL lock_timeout TO DEFAULT";

pub(crate) const CLOCK_ALL_TENANTS: &str = "SELECT clock_timestamp()";

// The tenants (docs/decisions/0089-tenants.md).

pub(crate) const TENANTS_ALL_TENANTS: &str =
    "SELECT name, added_at, closed_at FROM tenants ORDER BY added_at, name";

pub(crate) const TENANT_HAS: &str = "\
    SELECT count(*), count(key_ref), (SELECT count(*) FROM journal j \
        WHERE j.tenant = $1 AND j.phase = 'open' AND NOT EXISTS (SELECT 1 FROM objects o \
            WHERE o.tenant = $1 AND o.id = j.object_id)) \
    FROM objects WHERE tenant = $1";

pub(crate) const ADD_TENANT_ALL_TENANTS: &str = "INSERT INTO tenants (name) VALUES ($1)";

pub(crate) const CLOSE_TENANT_ALL_TENANTS: &str =
    "UPDATE tenants SET closed_at = COALESCE(closed_at, clock_timestamp()) WHERE name = $1";

/// Nobody comes in by one of a tenant that was closed.
pub(crate) const END_TICKETS_OF: &str = "DELETE FROM tickets WHERE tenant = $1";

/// Some of the objects of a tenant that is being removed: those with no key
/// and, if `$2`, the others too; and none that has an operation open.
pub(crate) const FORGET_OBJECTS: &str = "\
    DELETE FROM objects WHERE tenant = $1 AND id IN ( \
        SELECT o.id FROM objects o WHERE o.tenant = $1 AND ($2 OR o.key_ref IS NULL) \
            AND NOT EXISTS (SELECT 1 FROM journal j \
                WHERE j.tenant = $1 AND j.object_id = o.id AND j.phase = 'open') \
        ORDER BY o.seq LIMIT $3::bigint) \
    RETURNING id, CASE WHEN key_ref IS NOT NULL THEN COALESCE(key_label, id) END";

/// Nothing, if the tenant is not one in use: whatever each node believes, no
/// object is added to one that was closed.
pub(crate) const INSERT_OBJECT: &str = "\
    INSERT INTO objects \
        (tenant, id, object_type, state, owner, key_ref, key_class, key_format, public_part, \
        activation_date, deactivation_date, protect_stop_date, usage_mask, key_label, \
        names_lower) \
    SELECT $1::text, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, \
        lower($15::text COLLATE pg_catalog.pg_c_utf8) \
    WHERE EXISTS (SELECT 1 FROM tenants WHERE name = $1 AND closed_at IS NULL)";

pub(crate) const INSERT_ATTRIBUTE: &str = "\
    INSERT INTO attributes (tenant, object_id, position, name, value, text_key, number_key) \
    VALUES ($1, $2, $3, $4, $5, $6, $7)";

pub(crate) const SELECT_OBJECT: &str = "\
    SELECT version, object_type, state, owner, key_ref, key_class, key_format, public_part, \
        key_label \
    FROM objects WHERE tenant = $1 AND id = $2";

pub(crate) const SELECT_ATTRIBUTES: &str = "\
    SELECT name, value, text_key, number_key \
    FROM attributes WHERE tenant = $1 AND object_id = $2 ORDER BY position";

pub(crate) const OBJECT_EXISTS: &str = "SELECT 1 FROM objects WHERE tenant = $1 AND id = $2";

pub(crate) const UPDATE_OBJECT: &str = "\
    UPDATE objects SET version = version + 1, object_type = $4, state = $5, owner = $6, \
        key_ref = $7, key_class = $8, key_format = $9, public_part = $10, \
        activation_date = $11, deactivation_date = $12, protect_stop_date = $13, \
        usage_mask = $14, key_label = $15, \
        names_lower = lower($16::text COLLATE pg_catalog.pg_c_utf8) \
    WHERE tenant = $1 AND id = $2 AND version = $3";

pub(crate) const DELETE_ATTRIBUTES: &str =
    "DELETE FROM attributes WHERE tenant = $1 AND object_id = $2";

/// A name no other object of the tenant may have: its hash, which is the
/// key of the table. The name is a value of the statement, as every text
/// from outside is.
pub(crate) const INSERT_NAME: &str = "\
    INSERT INTO names (tenant, name_hash, object_id) \
    VALUES ($1, sha256(convert_to($2, 'UTF8')), $3)";

/// The same, for a name the object had already: if it is of another
/// object since before a name was of one alone (schema change 3), it stays
/// so.
pub(crate) const INSERT_NAME_AGAIN: &str = "\
    INSERT INTO names (tenant, name_hash, object_id) \
    VALUES ($1, sha256(convert_to($2, 'UTF8')), $3) ON CONFLICT DO NOTHING";

pub(crate) const NAMES_HAD: &str = "\
    SELECT text_key FROM attributes \
    WHERE tenant = $1 AND object_id = $2 AND name = $3 AND text_key IS NOT NULL";

pub(crate) const DELETE_NAMES: &str = "DELETE FROM names WHERE tenant = $1 AND object_id = $2";

pub(crate) const NAME_TAKEN: &str = "\
    SELECT 1 FROM names WHERE tenant = $1 AND name_hash = sha256(convert_to($2, 'UTF8'))";

pub(crate) const DELETE_OBJECT: &str =
    "DELETE FROM objects WHERE tenant = $1 AND id = $2 AND version = $3";

/// A page of a search: this, then `FIND_OWNER` or `FIND_OWNERS`, then
/// `FIND_STATE_AT` if it is asked, a part for each other thing the search
/// asks, `FIND_ORDER`, `FIND_LIMIT` and `FIND_OFFSET`.
pub(crate) const FIND: &str = "SELECT o.id FROM objects o WHERE o.tenant = $1";

/// How many objects a search finds, counted up to a number: the same
/// parts, and then `FIND_COUNTED_TO` and `FIND_COUNTED`.
pub(crate) const COUNT: &str = "SELECT count(*) FROM (SELECT 1 FROM objects o WHERE o.tenant = $1";

/// The same as [`FIND`] with its place, for whoever operates the server: of every client,
/// or of the one that `$2` says. An owner that begins with `(` is no client.
/// Then the same parts, but for those of the owners, and `FIND_BEFORE`.
pub(crate) const EVERY_CLIENT: &str = "\
    SELECT o.id, o.seq FROM objects o WHERE o.tenant = $1 \
        AND o.owner NOT LIKE '(%' AND ($2::text IS NULL OR o.owner = $2)";
/// Which of some identifiers they have.
pub(crate) const THOSE_OF_EVERY_CLIENT: &str = "\
    SELECT o.id FROM objects o WHERE o.tenant = $1 AND o.id = ANY ($2) \
        AND o.owner NOT LIKE '(%'";
/// Which of some identifiers a group (`$3`) made by KMIP has that is not in these
/// states. Their owners begin with `(users) `, which `$5` has.
pub(crate) const GROUPS_OF_EVERY_CLIENT: &str = "\
    SELECT o.id FROM objects o WHERE o.tenant = $1 AND o.id = ANY ($2) \
        AND o.object_type = $3 AND o.state <> ALL ($4) AND starts_with(o.owner, $5)";
/// Before it to count, with `FIND_COUNTED_TO` and `FIND_COUNTED` after it.
pub(crate) const FIND_COUNT_OF: &str = "SELECT count(*) FROM (";
/// Followed by the number of its parameter.
pub(crate) const FIND_BEFORE: &str = " AND o.seq < $";

/// Whose objects: of one owner, or of any of several. With one, the
/// search walks `objects_by_owner` in its order and stops at its limit.
pub(crate) const FIND_OWNER: &str = " AND o.owner = $2";
pub(crate) const FIND_OWNERS: &str = " AND o.owner = ANY ($2)";

/// The state of an object at a time, given the time, the states before, during and after its
/// use, and whether the date that stops the protection ends its use too.
macro_rules! state_at {
    ($now:literal, $before:literal, $during:literal, $after:literal, $protect_stop:literal) => {
        concat!(
            "CASE WHEN o.state = ",
            $before,
            " AND (o.activation_date IS NULL \
                 OR o.activation_date > ",
            $now,
            ") THEN ",
            $before,
            " \
             WHEN o.state IN (",
            $before,
            ", ",
            $during,
            ") AND (o.deactivation_date <= ",
            $now,
            " \
                 OR (",
            $protect_stop,
            " AND o.protect_stop_date <= ",
            $now,
            ")) THEN ",
            $after,
            " \
             WHEN o.state = ",
            $before,
            " THEN ",
            $during,
            " ELSE o.state END"
        )
    };
}

/// The state of an object at a time (`StateAt` of the core): the one its
/// last operation left, moved by the dates that have come since. It goes
/// right after the owners, so that its parameters are these: `$3` the
/// time, `$4` the states asked for, `$5`, `$6` and `$7` the states before,
/// during and after its use, and `$8` whether the date that stops the
/// protection ends its use too.
pub(crate) const FIND_STATE_AT: &str = concat!(
    " AND ",
    state_at!("$3", "$5", "$6", "$7", "$8"),
    " = ANY ($4)"
);

/// How many objects the clients have, by type and by their state at a time: the parameters
/// are those of [`FIND_STATE_AT`] but for the state asked for, in its order.
pub(crate) const OBJECTS_COUNTED_ALL_TENANTS: &str = concat!(
    "SELECT o.object_type, ",
    state_at!(
        "$1::bigint",
        "$2::bigint",
        "$3::bigint",
        "$4::bigint",
        "$5::boolean"
    ),
    " AS state, count(*) FROM objects o WHERE o.owner NOT LIKE '(%' \
     GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2"
);

/// The server that the catalogue is in, and the connection that asks. The connections are of
/// every program, which PostgreSQL tells to any role, and those that it keeps for its
/// administrators are not to be had.
pub(crate) const DATABASE_ALL_TENANTS: &str = "\
    SELECT split_part(current_setting('server_version'), ' ', 1), \
        (SELECT version FROM pg_stat_ssl WHERE pid = pg_backend_pid()), \
        pg_database_size(current_database()), \
        (SELECT COALESCE(sum(numbackends), 0)::bigint FROM pg_stat_database), \
        current_setting('max_connections')::bigint \
            - current_setting('superuser_reserved_connections')::bigint \
            - current_setting('reserved_connections')::bigint";
/// The two together, with the mask in both parameters: `mask & asked =
/// asked`. A mask that is not there is not found.
pub(crate) const FIND_USAGE: &str = " AND o.usage_mask & $";
pub(crate) const FIND_USAGE_IS: &str = " = $";
/// Each followed by the number of its parameter.
pub(crate) const FIND_ID: &str = " AND o.id = $";
pub(crate) const FIND_TYPE: &str = " AND o.object_type = $";
/// And then by `)`.
pub(crate) const FIND_LEFT_IN: &str = " AND o.state = ANY ($";
/// One for each condition on an attribute: followed by the number of the
/// parameter with the name, by one comparison, and by `)`.
pub(crate) const FIND_AND: &str = " AND ";
pub(crate) const FIND_ATTRIBUTE: &str = "\
    EXISTS (SELECT 1 FROM attributes a \
    WHERE a.tenant = $1 AND a.object_id = o.id AND a.name = $";
/// Each followed by the number of its parameter.
/// The expression of `attributes_by_text`, which has the rows of each tenant
/// apart: no tenant has a space in its name.
pub(crate) const FIND_TEXT: &str = " AND a.tenant || ' ' || a.text_key = $1 || ' ' || $";
pub(crate) const FIND_NUMBER: &str = " AND a.number_key = $";
pub(crate) const FIND_FROM: &str = " AND a.number_key >= $";
pub(crate) const FIND_TO: &str = " AND a.number_key <= $";
pub(crate) const FIND_WHOLE: &str = " AND a.value = $";
/// A filter of whoever operates the server (`Filter` of the core): one of the first two, what
/// it looks at, and `)`.
pub(crate) const FIND_THAT: &str = " AND (";
pub(crate) const FIND_NOT_THAT: &str = " AND NOT (";
/// Before what is asked of an attribute, and never so: no place is less than zero. With an OR
/// PostgreSQL reads those that have it once, and remembers them. Without it, it counts on
/// finding a page of them soon, and looks at the attributes of each object, one by one, when
/// there are few or none: ten times longer (decision 0106).
pub(crate) const FIND_NEVER_OR: &str = "o.seq < 0 OR ";
pub(crate) const FIND_ID_IS: &str = "o.id = ANY ($";
pub(crate) const FIND_OWNER_IS: &str = "o.owner = ANY ($";
pub(crate) const FIND_TYPE_IS: &str = "o.object_type = ANY ($";
/// Followed by the number of its parameter and by `FIND_BITS_ARE`.
pub(crate) const FIND_BITS: &str = "EXISTS (SELECT 1 FROM unnest($";
pub(crate) const FIND_BITS_ARE: &str = "::bigint[]) AS asked WHERE o.usage_mask & asked = asked)";
/// The texts of `FIND_TEXT`, each with its tenant, as `attributes_by_text` has them.
pub(crate) const FIND_TEXTS: &str = "\
    \x20AND a.tenant || ' ' || a.text_key \
        = ANY (ARRAY(SELECT $1 || ' ' || asked FROM unnest($";
pub(crate) const FIND_TEXTS_END: &str = "::text[]) AS asked))";
pub(crate) const FIND_NUMBERS: &str = " AND a.number_key = ANY ($";
/// A part of a text, in any capitals: `FIND_NONE`, and for each part that may be there one
/// of those that follow, the number of its parameter and `FIND_PART_END`. `strpos` has no
/// letter that stands for others. The collation is in every PostgreSQL 18, and not that of the
/// database, which may know the capitals of ASCII alone.
pub(crate) const FIND_NONE: &str = "false";
/// Before the names of an object, which may have none, for the whole to be true or false.
pub(crate) const FIND_IF_NAMED: &str = "o.names_lower IS NOT NULL AND (";
pub(crate) const FIND_OR: &str = " OR ";
pub(crate) const FIND_ID_HAS: &str = "\
    \x20OR strpos(lower(o.id COLLATE pg_catalog.pg_c_utf8), lower($";
pub(crate) const FIND_OWNER_HAS: &str = "\
    \x20OR strpos(lower(o.owner COLLATE pg_catalog.pg_c_utf8), lower($";
/// The names of the object, which are in small letters already.
pub(crate) const FIND_NAMES_HAVE: &str = " OR strpos(o.names_lower, lower($";
pub(crate) const FIND_TEXT_HAS: &str = "\
    \x20OR strpos(lower(a.text_key COLLATE pg_catalog.pg_c_utf8), lower($";
pub(crate) const FIND_PART_END: &str = "::text COLLATE pg_catalog.pg_c_utf8)) > 0";
/// Followed by the number of its parameter, and by `)`.
pub(crate) const FIND_AFTER: &str = "\
    \x20AND o.seq < (SELECT last.seq FROM objects last \
    WHERE last.tenant = $1 AND last.id = $";
/// The most recently created first. `seq` is of one object alone, so the
/// order is whole, and the pages of a search do not overlap.
pub(crate) const FIND_ORDER: &str = " ORDER BY o.seq DESC";
/// Each followed by the number of its parameter.
pub(crate) const FIND_LIMIT: &str = " LIMIT $";
pub(crate) const FIND_OFFSET: &str = " OFFSET $";
pub(crate) const FIND_COUNTED_TO: &str = " LIMIT $";
pub(crate) const FIND_COUNTED: &str = ") AS counted";

/// No row, if it is a creation and the tenant is not one in use: the backend is
/// not asked for a key that no object could have ([`INSERT_OBJECT`]).
pub(crate) const JOURNAL_OPEN: &str = "\
    INSERT INTO journal (tenant, object_id, kind, due_at, key_label) \
    SELECT $1::text, $2, $3::text, \
        clock_timestamp() + $4::bigint * interval '1 millisecond', $5 \
    WHERE $3::text NOT IN ('create', 'import') \
        OR EXISTS (SELECT 1 FROM tenants WHERE name = $1 AND closed_at IS NULL) \
    RETURNING seq";

pub(crate) const JOURNAL_KEY: &str = "\
    UPDATE journal SET key_ref = $3 WHERE tenant = $1 AND seq = $2 AND phase = 'open'";

pub(crate) const JOURNAL_CLOSE: &str = "\
    UPDATE journal SET phase = $3, last_error = COALESCE($4, last_error), \
        closed_at = clock_timestamp(), key_ref = NULL \
    WHERE tenant = $1 AND seq = $2 AND phase = 'open'";

pub(crate) const JOURNAL_RETRY: &str = "\
    UPDATE journal SET attempts = attempts + 1, last_error = $3, \
        due_at = clock_timestamp() + $4::bigint * interval '1 millisecond' \
    WHERE tenant = $1 AND seq = $2 AND phase = 'open'";

pub(crate) const JOURNAL_TAKE: &str = "\
    UPDATE journal SET due_at = clock_timestamp() + $3::bigint * interval '1 millisecond' \
    WHERE tenant = $1 AND seq = $2 AND phase = 'open' AND due_at <= clock_timestamp()";

pub(crate) const JOURNAL_EXISTS: &str = "SELECT 1 FROM journal WHERE tenant = $1 AND seq = $2";

/// The columns of an open row. The two times are counted here, by the
/// clock of the database, in milliseconds.
macro_rules! journal_entry {
    ($rest:literal) => {
        concat!(
            "SELECT seq, tenant, object_id, kind, attempts, last_error, \
                (EXTRACT(EPOCH FROM clock_timestamp() - opened_at) * 1000)::bigint, \
                (EXTRACT(EPOCH FROM due_at - clock_timestamp()) * 1000)::bigint, \
                key_label, (EXTRACT(EPOCH FROM due_at) * 1000000)::bigint, key_ref, \
                (EXTRACT(EPOCH FROM opened_at) * 1000000)::bigint \
            FROM journal WHERE phase = 'open' AND ",
            $rest
        )
    };
}

pub(crate) const JOURNAL_OPEN_ON: &str = journal_entry!("tenant = $1 AND object_id = $2");

/// The object whose key has this label, or that an open operation is about.
/// Without a label of its own, a key has the identifier of its object. One that
/// has a key goes before one that has none: the client of an Import may give the
/// identifier of an object of another tenant, which is its label, to a
/// certificate.
pub(crate) const LABELLED_ALL_TENANTS: &str = "\
    SELECT o.tenant, o.id, o.key_ref IS NOT NULL FROM objects o WHERE o.key_label = $1 \
    UNION ALL \
    SELECT o.tenant, o.id, o.key_ref IS NOT NULL \
    FROM tenants t JOIN objects o ON t.name = o.tenant AND o.id = $1 \
    WHERE o.key_label IS NULL \
    UNION ALL \
    SELECT j.tenant, j.object_id, true FROM journal j WHERE j.phase = 'open' \
        AND (j.key_label = $1 OR (j.object_id = $1 AND j.key_label IS NULL)) \
    ORDER BY 3 DESC LIMIT 1";

pub(crate) const IDENTIFIED_ALL_TENANTS: &str =
    "SELECT o.tenant, o.id FROM tenants t JOIN objects o ON t.name = o.tenant AND o.id = $1";

pub(crate) const OBJECT_OF_KEY_ALL_TENANTS: &str = "\
    SELECT tenant, id FROM objects WHERE key_ref = $1 \
    UNION ALL \
    SELECT tenant, object_id FROM journal WHERE phase = 'open' AND key_ref = $1 \
    LIMIT 1";

pub(crate) const JOURNAL_DUE_ALL_TENANTS: &str =
    journal_entry!("due_at <= clock_timestamp() ORDER BY due_at, seq LIMIT $1::bigint");

/// Or of the one of `$3`, if it is not null.
pub(crate) const JOURNAL_OPEN_ALL_TENANTS: &str = journal_entry!(
    "seq > $1 AND COALESCE($3::text, tenant) = tenant ORDER BY seq LIMIT $2::bigint"
);

/// The numbers and the times of some new lines, in order.
pub(crate) const AUDIT_STAMPS_ALL_TENANTS: &str = "\
    SELECT nextval(pg_get_serial_sequence('audit', 'seq')::regclass), clock_timestamp() \
    FROM generate_series(1, $1::bigint)";

pub(crate) const INSERT_AUDIT: &str = "\
    INSERT INTO audit \
        (tenant, seq, at, request, client, operation, object_id, outcome, user_name, door, \
         line_hash) \
    OVERRIDING SYSTEM VALUE \
    SELECT $1::text, line.* FROM unnest($2::bigint[], $3::timestamptz[], $4::bytea[], \
        $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], \
        $10::text[], $11::bytea[]) AS line \
    RETURNING seq";

/// The columns of a line, in the order `chain::audited` reads them.
macro_rules! audit_line {
    ($rest:literal) => {
        audit_line!("door", $rest)
    };
    ($door:literal, $rest:literal) => {
        concat!(
            "SELECT at, request, client, operation, object_id, outcome, seq, tenant, user_name, ",
            $door,
            $rest
        )
    };
}

/// **In the order of their key, whatever the order they are given in**: two
/// servers that add to the same two counters wait for one another, and never
/// each for the other, which PostgreSQL ends by refusing one of them.
pub(crate) const ADD_USES: &str = "\
    INSERT INTO counters (tenant, object_id, name, uses) \
    SELECT objects.tenant, id, name, uses \
    FROM unnest($2::text[], $3::text[], $4::bigint[]) AS used (object_id, name, uses) \
        JOIN objects ON tenant = $1 AND id = object_id \
    ORDER BY id, name \
    ON CONFLICT (tenant, object_id, name) DO UPDATE SET uses = counters.uses + excluded.uses";

pub(crate) const USES: &str =
    "SELECT name, uses FROM counters WHERE tenant = $1 AND object_id = $2 AND uses <> 0";

pub(crate) const SELECT_AUDIT: &str =
    audit_line!(" FROM audit WHERE tenant = $1 AND object_id = $2 ORDER BY seq");

/// A page of the objects that have a key, in the order of their identifiers.
/// No identifier is empty, so the first page is after the empty one.
pub(crate) const OBJECTS_WITH_KEY: &str = "\
    SELECT id FROM objects WHERE tenant = $1 AND id > $2 AND key_ref IS NOT NULL \
    ORDER BY id LIMIT $3::bigint";

/// What is remembered of a hash.
pub(crate) const KEY_FACT: &str =
    "SELECT half, revoked, made_for FROM key_facts WHERE tenant = $1 AND hash = $2";

/// Remembers more of it. What there was stays.
pub(crate) const REMEMBER: &str = "\
    INSERT INTO key_facts (tenant, hash, half, revoked) VALUES ($1, $2, $3, $4) \
    ON CONFLICT (tenant, hash) DO UPDATE SET \
        half = COALESCE(key_facts.half, EXCLUDED.half), \
        revoked = key_facts.revoked OR EXCLUDED.revoked";

/// Whether an object is a private key with this hash.
pub(crate) const IS_THAT_PRIVATE_KEY: &str = "\
    SELECT 1 FROM objects o JOIN attributes a ON a.tenant = o.tenant AND a.object_id = o.id \
    WHERE o.tenant = $1 AND o.id = $2 AND o.object_type = 4 \
        AND a.name = 'y:Public Key Hash' AND a.text_key = $3";

/// Whether the owner has the other half of a key: an object of this type, with this hash
/// and left in one of these states, or in any with none.
pub(crate) const OWNER_HAS_HALF: &str = "\
    SELECT 1 FROM attributes a JOIN objects o ON o.tenant = a.tenant AND o.id = a.object_id \
    WHERE a.tenant = $1 AND a.name = 'y:Public Key Hash' \
        AND (a.tenant || ' ' || a.text_key) = ($1 || ' ' || $3) \
        AND o.owner = $2 AND o.object_type = $4 \
        AND ($5::bigint[] IS NULL OR o.state = ANY ($5)) LIMIT 1";

/// Notes what the keys that come of a hash are for, if nobody did.
pub(crate) const NOTE_USE: &str = "\
    INSERT INTO key_facts (tenant, hash, made_for) VALUES ($1, $2, $3) \
    ON CONFLICT (tenant, hash) DO NOTHING";

pub(crate) const NOTED_USE: &str = "SELECT made_for FROM key_facts WHERE tenant = $1 AND hash = $2";

/// A page of the objects of a type that have no hash and may have one: those that are not
/// destroyed.
pub(crate) const WITH_NO_HASH: &str = "\
    SELECT o.id FROM objects o WHERE o.tenant = $1 AND o.id > $2 \
        AND o.object_type = $4 AND o.state NOT IN (5, 6) \
        AND NOT EXISTS (SELECT 1 FROM attributes a WHERE a.tenant = $1 AND a.object_id = o.id \
            AND a.name = 'y:Public Key Hash') \
    ORDER BY o.id LIMIT $3::bigint";

/// Which of these references an object has.
pub(crate) const KNOWN_KEYS_ALL_TENANTS: &str =
    "SELECT key_ref FROM objects WHERE key_ref = ANY($1)";

// The nodes of a server that are alive, which the locks of their connections
// say, and the change of the schema, which waits for them to be gone (decision
// 0081). The first lock is of the catalogue, by the number of its schema; the
// second says which node has it. 0x4b4d4950 is "KMIP" in ASCII.

/// Not in the statement that reads the schema: that one would see it as it was
/// before the wait.
pub(crate) const NODE_JOINS_ALL_TENANTS: &str = "\
    SELECT pg_advisory_lock_shared(x'4b4d4950'::int4, current_schema()::regnamespace::oid::int4), \
        pg_advisory_lock_shared(current_schema()::regnamespace::oid::int4, $1::int4)";

pub(crate) const NODES_ARE_GONE_ALL_TENANTS: &str = "\
    SELECT pg_try_advisory_lock(x'4b4d4950'::int4, current_schema()::regnamespace::oid::int4)";

pub(crate) const NODES_MAY_JOIN_ALL_TENANTS: &str = "\
    SELECT pg_advisory_unlock(x'4b4d4950'::int4, current_schema()::regnamespace::oid::int4)";

pub(crate) const NODES_ALL_TENANTS: &str = "\
    SELECT count(DISTINCT objid) FROM pg_locks \
    WHERE locktype = 'advisory' AND objsubid = 2 AND granted \
        AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
        AND classid = current_schema()::regnamespace::oid";

/// The second lock of each connection says whose it is, and its backend, since
/// when and from where. PostgreSQL tells it of the connections of one's own role,
/// which is that of all the nodes.
pub(crate) const NODES_OF_THE_CATALOGUE_ALL_TENANTS: &str = "\
    SELECT mine.objid::bigint, min(host(activity.client_addr)), \
        min(activity.backend_start) AS since \
    FROM pg_locks AS mine JOIN pg_stat_activity AS activity ON activity.pid = mine.pid \
    WHERE mine.locktype = 'advisory' AND mine.objsubid = 2 AND mine.granted \
        AND mine.database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
        AND mine.classid = current_schema()::regnamespace::oid \
        AND activity.backend_start IS NOT NULL \
    GROUP BY mine.objid ORDER BY since, mine.objid LIMIT 1000";

// The chain of the audit trail. Its transactions, and those of the two
// statements above, are not serializable: they
// take the lock of the one row of `audit_chain`, and a request that writes
// lines meanwhile is not told it lost to them. Nor are those that only add
// lines and uses ([`ADD_USES`]), of which two are often at one counter.

pub(crate) const BEGIN_READ_COMMITTED: &str = "BEGIN ISOLATION LEVEL READ COMMITTED";

pub(crate) const CHAIN_LOCK_ALL_TENANTS: &str = "SELECT place, hash FROM audit_chain FOR UPDATE";

pub(crate) const CHAIN_WAITING_ALL_TENANTS: &str =
    "SELECT seq, line_hash FROM audit WHERE place IS NULL ORDER BY seq LIMIT $1::bigint";

pub(crate) const CHAIN_PLACE_ALL_TENANTS: &str = "\
    UPDATE audit SET place = line.place, hash = line.hash \
    FROM unnest($1::bigint[], $2::bigint[], $3::bytea[]) AS line (seq, place, hash) \
    WHERE audit.seq = line.seq AND audit.place IS NULL";

pub(crate) const CHAIN_END_ALL_TENANTS: &str = "UPDATE audit_chain SET place = $1, hash = $2";

pub(crate) const CHAIN_HEAD_ALL_TENANTS: &str = "\
    SELECT place, hash, sent, (SELECT count(*) FROM audit WHERE audit.place IS NULL) \
    FROM audit_chain";

/// What waits, and since when: the open rows of the journal, the lines with
/// no place in the chain and, if `$1`, those that were not sent. Each part is
/// of an index that has only what waits, or of one row.
pub(crate) const WAITING_ALL_TENANTS: &str = "\
    SELECT (SELECT count(*) FROM journal WHERE phase = 'open'), \
        (EXTRACT(EPOCH FROM clock_timestamp() - \
            (SELECT min(opened_at) FROM journal WHERE phase = 'open')) * 1000)::bigint, \
        (SELECT count(*) FROM audit WHERE audit.place IS NULL) \
            + CASE WHEN $1::boolean THEN greatest(place - sent, 0) ELSE 0 END, \
        (EXTRACT(EPOCH FROM clock_timestamp() - COALESCE( \
            CASE WHEN $1::boolean THEN (SELECT at FROM audit WHERE audit.place = sent + 1) END, \
            (SELECT at FROM audit WHERE audit.place IS NULL ORDER BY seq LIMIT 1))) * 1000)::bigint \
    FROM audit_chain";

pub(crate) const CHAIN_LINES_ALL_TENANTS: &str = audit_line!(
    ", place, line_hash, hash FROM audit \
     WHERE place IS NOT NULL AND place >= $1::bigint AND (place, seq) > ($1::bigint, $2::bigint) \
     ORDER BY place, seq LIMIT $3::bigint"
);

/// The lines that are found in a piece of the trail, going back, and the last line of
/// the piece whether it is or not. `nth` counts all that the piece has.
macro_rules! audit_back {
    ($piece:literal) => {
        concat!(
            audit_line!(
                ", place, line_hash, hash, nth, fits FROM ( \
                 SELECT *, row_number() OVER back AS nth, \
                    lead(seq) OVER back IS NULL AS ends_it, \
                    COALESCE(($4::text IS NULL OR object_id = $4) \
                        AND ($5::text IS NULL OR client = $5) \
                        AND ($6::text IS NULL OR user_name = $6) \
                        AND ($7::text IS NULL OR operation = $7) \
                        AND ($8::text IS NULL \
                            OR COALESCE(split_part(outcome, ': ', 1), 'intention') = $8) \
                        AND ($9::bytea IS NULL OR request = $9) \
                        AND ($10::timestamptz IS NULL OR at >= $10) \
                        AND ($11::timestamptz IS NULL OR at < $11) \
                        AND COALESCE($12::text, tenant) = tenant, false) AS fits \
                 FROM ("
            ),
            $piece,
            " ORDER BY seq DESC LIMIT $2::bigint) AS piece \
              WINDOW back AS (ORDER BY seq DESC)) AS looked_at \
              WHERE fits OR ends_it ORDER BY seq DESC LIMIT $3::bigint"
        )
    };
}

pub(crate) const CHAIN_BACK_ALL_TENANTS: &str =
    audit_back!("SELECT * FROM audit WHERE seq < $1::bigint");

/// The same through the lines of one object alone, by the index that has them, which
/// begins with the tenant: of the one of `$12`, or of each. Only for one with few lines ([`CHAIN_OF_OBJECT_ALL_TENANTS`]): it may read all of them.
pub(crate) const CHAIN_BACK_OF_OBJECT_ALL_TENANTS: &str = audit_back!(
    "SELECT a.* FROM tenants t JOIN audit a ON t.name = a.tenant AND a.object_id = $4 \
         WHERE COALESCE($12::text, t.name) = t.name AND a.seq < $1::bigint"
);

/// How many lines an object has, counted up to `$2`.
pub(crate) const CHAIN_OF_OBJECT_ALL_TENANTS: &str = "\
    SELECT count(*) FROM (SELECT FROM tenants t \
        JOIN audit a ON t.name = a.tenant AND a.object_id = $1 \
        WHERE COALESCE($3::text, t.name) = t.name LIMIT $2::bigint) AS of_it";

pub(crate) const CHAIN_SENT_ALL_TENANTS: &str =
    "UPDATE audit_chain SET sent = greatest(sent, $1::bigint)";

pub(crate) const CHAIN_KEY_ALL_TENANTS: &str = "SELECT key_check FROM audit_chain";

// Of the schema change that begins the chain.

pub(crate) const CHAIN_UNHASHED_ALL_TENANTS: &str =
    // There is no door yet when it runs: a later change brings it.
    audit_line!(
        "NULL::text",
        " FROM audit WHERE seq > $1::bigint ORDER BY seq LIMIT $2::bigint"
    );

pub(crate) const CHAIN_HASHED_ALL_TENANTS: &str = "\
    UPDATE audit SET line_hash = line.hash \
    FROM unnest($1::bigint[], $2::bytea[]) AS line (seq, hash) WHERE audit.seq = line.seq";

pub(crate) const CHAIN_BEGUN_ALL_TENANTS: &str = "UPDATE audit_chain SET key_check = $1";

pub(crate) const CHAIN_CLOSED_ALL_TENANTS: &str = "\
    ALTER TABLE audit ALTER COLUMN line_hash SET NOT NULL; \
    ALTER TABLE audit_chain ALTER COLUMN key_check SET NOT NULL";

// Where the catalogue is, to know one that was restored from a copy
// (docs/decisions/0068-a-catalogue-that-was-restored.md).

/// A statement with the place the catalogue is in now written where it says:
/// which PostgreSQL, which database, which table, and on which timeline. A
/// copy made with `pg_dump` gets another table when it is restored, and going
/// back to a point in time begins another timeline.
macro_rules! here {
    ($before:literal, $after:literal) => {
        concat!(
            $before,
            "concat_ws('/', \
                (SELECT system_identifier FROM pg_control_system()), \
                (SELECT oid FROM pg_database WHERE datname = current_database()), \
                'objects'::regclass::oid, \
                left(pg_walfile_name(pg_current_wal_lsn()), 8))",
            $after
        )
    };
}

pub(crate) const META_BEGUN_ALL_TENANTS: &str = here!(
    "INSERT INTO meta (plugin, home) VALUES ($1, ",
    ") ON CONFLICT DO NOTHING"
);

pub(crate) const HOME_BEGUN_ALL_TENANTS: &str =
    here!("UPDATE meta SET home = ", " WHERE home IS NULL");

pub(crate) const HOME_ALL_TENANTS: &str = here!("SELECT home, ", " FROM meta");

pub(crate) const HOME_LEFT_ALL_TENANTS: &str = "UPDATE meta SET home = ''";

/// The backend the keys are in. Whoever reads it to change it is alone until it
/// ends: a node that starts meanwhile waits, and reads what was written.
pub(crate) const BACKEND_ALL_TENANTS: &str = "SELECT backend FROM meta FOR UPDATE";

pub(crate) const BACKEND_IS_ALL_TENANTS: &str = "UPDATE meta SET backend = $1";

// What changed, for who listens.

pub(crate) const INSERT_CHANGE: &str = "\
    INSERT INTO changes (tenant, place, object, changed, gone, replaced) \
    VALUES ($1, $2, $3, $4, $5, $6)";

/// What was saved after a place, up to the oldest transaction that goes on:
/// one that began before others may be saved after them. There is always a
/// row, which says how far it is and when.
pub(crate) const CHANGES_ALL_TENANTS: &str = "\
    WITH now AS MATERIALIZED ( \
        SELECT pg_snapshot_xmin(pg_current_snapshot()) AS oldest, clock_timestamp() AS at) \
    SELECT now.oldest::text, now.at, told.xid::text, told.place, told.object, told.owner, \
        told.changed, told.gone, told.replaced, told.tenant \
    FROM now LEFT JOIN LATERAL ( \
        SELECT changes.*, objects.owner FROM changes \
        JOIN objects ON (objects.tenant, objects.id) = (changes.tenant, changes.object) \
        WHERE (changes.xid, changes.place) > ($1::text::xid8, $2) \
            AND changes.xid < now.oldest \
        ORDER BY changes.xid, changes.place LIMIT $3) AS told ON true \
    ORDER BY told.xid, told.place";

pub(crate) const FORGET_CHANGES_ALL_TENANTS: &str =
    "DELETE FROM changes WHERE xid < $1::text::xid8";

/// A copy has those of another time, with numbers that will come again.
pub(crate) const END_CHANGES_ALL_TENANTS: &str = "DELETE FROM changes";

// The tickets of *Login*. Their time is that of the clock of PostgreSQL, which
// is one for all the nodes.

pub(crate) const FORGET_TICKETS: &str =
    "DELETE FROM tickets WHERE tenant = $1 AND forget <= clock_timestamp()";

/// How many of one user of one client are good.
pub(crate) const GOOD_TICKETS: &str = "\
    SELECT count(*) FROM tickets \
    WHERE tenant = $1 AND client = $2 AND user_name IS NOT DISTINCT FROM $3 \
        AND until > clock_timestamp() AND uses_left IS DISTINCT FROM 0";

/// Those of the same that are over, but for the last ones.
pub(crate) const FORGET_OLD_TICKETS: &str = "\
    DELETE FROM tickets WHERE tenant = $1 AND value IN ( \
        SELECT value FROM tickets \
        WHERE tenant = $1 AND client = $2 AND user_name IS NOT DISTINCT FROM $3 \
            AND NOT (until > clock_timestamp() AND uses_left IS DISTINCT FROM 0) \
        ORDER BY until DESC OFFSET $4)";

pub(crate) const INSERT_TICKET: &str = "\
    INSERT INTO tickets (tenant, client, user_name, value, certificate, verifier, uses_left, \
        until, forget) \
    VALUES ($1, $2, $3, $4, $5, $6, $7, \
        clock_timestamp() + $8::bigint * interval '1 millisecond', \
        clock_timestamp() + $9::bigint * interval '1 millisecond')";

pub(crate) const TICKET: &str = "\
    SELECT client, certificate, user_name, verifier, uses_left, until <= clock_timestamp() \
    FROM tickets WHERE tenant = $1 AND value = $2";

/// Those of a client that are good, the first to be over before: from the moment
/// of a place, and past as many as were read of that moment.
//
// shortcut: it reads the tickets of every client of the tenant, as `GOOD_TICKETS`
// does at each Login: they have no index but by their value. There are twice
// `limits.tickets_per_user` for each user at most. An index by the client and the
// time if a server has hundreds of thousands.
pub(crate) const GOOD_TICKETS_OF: &str = "\
    SELECT certificate, user_name, until, uses_left, verifier FROM tickets \
    WHERE tenant = $1 AND client = $2 \
        AND until > clock_timestamp() AND uses_left IS DISTINCT FROM 0 \
        AND ($3::timestamptz IS NULL OR until >= $3) \
    ORDER BY until, value LIMIT $4 OFFSET $5";

/// It looks and it takes in one statement: of two nodes at the last use, the
/// second waits for the first and finds none.
pub(crate) const USE_TICKET: &str = "\
    UPDATE tickets SET uses_left = uses_left - 1 \
    WHERE tenant = $1 AND value = $2 AND uses_left > 0 AND until > clock_timestamp()";

pub(crate) const END_TICKET: &str = "\
    UPDATE tickets SET until = clock_timestamp(), \
        forget = clock_timestamp() + $3::bigint * interval '1 millisecond' \
    WHERE tenant = $1 AND value = $2 AND until > clock_timestamp()";

/// A copy has those that somebody logged out of after it was made.
pub(crate) const END_TICKETS_ALL_TENANTS: &str = "DELETE FROM tickets";

/// Nobody accepted it here before.
pub(crate) const HOME_ACCEPTED_ALL_TENANTS: &str = concat!(
    here!("UPDATE meta SET home = ", ""),
    here!(" WHERE home IS DISTINCT FROM ", "")
);

pub(crate) const JOURNAL_LEAVE_ALL_TENANTS: &str = "\
    UPDATE journal SET phase = 'failed', last_error = $1, closed_at = clock_timestamp(), \
        key_ref = NULL \
    WHERE phase = 'open' \
    RETURNING seq, tenant, object_id, kind, attempts, last_error, \
        (EXTRACT(EPOCH FROM clock_timestamp() - opened_at) * 1000)::bigint, 0::bigint, \
        key_label, 0::bigint, NULL::bytea, \
        (EXTRACT(EPOCH FROM opened_at) * 1000000)::bigint";

/// Whether the foreign keys are there, which `pg_restore` makes the last.
pub(crate) const WHOLE_ALL_TENANTS: &str = "\
    SELECT count(*) = 3 FROM pg_constraint \
    WHERE connamespace = current_schema()::regnamespace \
        AND conname IN ('attributes_object', 'names_object', 'counters_object')";

#[cfg(test)]
mod tests {
    /// The statements of this file: the name of each constant and its text.
    fn statements() -> Vec<(&'static str, &'static str)> {
        let source = include_str!("sql.rs");
        let source = source
            .split("#[cfg(test)]")
            .next()
            .expect("the part before the tests");
        source
            .split("pub(crate) const ")
            .skip(1)
            .map(|constant| {
                let (name, text) = constant.split_once(": &str =").expect("a text constant");
                (name, text)
            })
            .collect()
    }

    #[test]
    fn every_statement_names_its_tenant() {
        let statements = statements();
        assert!(statements.len() > 20, "the statements were not found");
        let mut all_tenants = Vec::new();
        for (name, text) in statements {
            let names_it = text.contains("tenant = $1")
                || (text.contains("(tenant, ")
                    && (text.contains("VALUES ($1, ") || text.contains("SELECT $1::text, ")));
            // Parts of the search, which follow one that names it.
            let part = name.starts_with("FIND_") && name != "FIND_ATTRIBUTE";
            if name.ends_with("ALL_TENANTS") {
                all_tenants.push(name);
                assert!(!text.contains("tenant = "), "{name} is not for all tenants");
            } else if !name.starts_with("BEGIN") && !part {
                assert!(
                    names_it,
                    "{name} does not name the tenant as its first parameter"
                );
            }
        }
        // Those of the chain, of the place of the catalogue and of its backend, of
        // its clock, of the nodes and of the tenants, which are of the server.
        let of_the_server = [
            "CHAIN_",
            "META_",
            "HOME_",
            "BACKEND_",
            "WHOLE_",
            "CLOCK_",
            "NODE",
            "TENANTS_",
            "ADD_TENANT_",
            "CLOSE_TENANT_",
        ];
        all_tenants.retain(|name| !of_the_server.iter().any(|start| name.starts_with(start)));
        assert_eq!(
            all_tenants,
            [
                // For whoever operates the server.
                "OBJECTS_COUNTED_ALL_TENANTS",
                "DATABASE_ALL_TENANTS",
                // The backend is compared with the whole catalogue.
                "LABELLED_ALL_TENANTS",
                "IDENTIFIED_ALL_TENANTS",
                "OBJECT_OF_KEY_ALL_TENANTS",
                "JOURNAL_DUE_ALL_TENANTS",
                "JOURNAL_OPEN_ALL_TENANTS",
                "AUDIT_STAMPS_ALL_TENANTS",
                "KNOWN_KEYS_ALL_TENANTS",
                "WAITING_ALL_TENANTS",
                // Told to each listener by its tenant (`WatchedStore`).
                "CHANGES_ALL_TENANTS",
                "FORGET_CHANGES_ALL_TENANTS",
                "END_CHANGES_ALL_TENANTS",
                "END_TICKETS_ALL_TENANTS",
                "JOURNAL_LEAVE_ALL_TENANTS"
            ]
        );
    }

    /// The statements of requests are here, where the test above reads
    /// them, and are not written from values anywhere else.
    #[test]
    fn requests_have_no_statement_outside_this_file() {
        let store = concat!(include_str!("store.rs"), include_str!("chain.rs"));
        for word in ["SELECT ", "INSERT ", "UPDATE ", "DELETE "] {
            assert!(
                !store.contains(word),
                "store.rs or chain.rs has {word:?}: a statement belongs in sql.rs, as a constant"
            );
        }
    }
}

#[cfg(all(test, feature = "testing"))]
mod plans {
    use std::time::{Duration, Instant, SystemTime};

    use kmipkit_server_core::store::{AuditSearch, Store};

    use crate::chain::PIECE_BACK;
    use crate::testing::TestCatalogue;

    /// On a long trail: going back is by the number of the lines, and through those of
    /// one object by the index of the objects. Neither reads the table whole nor
    /// sorts it. `--nocapture` shows the plans and what each took.
    #[test]
    fn going_back_reads_no_more_than_a_piece() {
        const LINES: u32 = 60_000;
        let catalogue = TestCatalogue::new();
        let store = catalogue.open("fake").unwrap();
        // Lines enough for the plans to be those of a real one. Their hashes are of
        // nothing, which nobody checks here.
        let made = format!(
            "INSERT INTO tenants (name) SELECT 't' || n FROM generate_series(0, 40) AS n; \
             INSERT INTO audit (tenant, at, request, client, operation, object_id, outcome, \
                 line_hash, place, hash) \
             SELECT 't' || n / 5000, now() - interval '1 second' * ({LINES} - n), \
                 decode(repeat('07', 16), 'hex'), 'app', 'Get', 'object ' || n % 5000, 'success', \
                 decode(repeat('00', 32), 'hex'), n, decode(repeat('00', 32), 'hex') \
             FROM generate_series(1, {LINES}) AS n; ANALYZE audit; ANALYZE tenants"
        );
        catalogue.client().batch_execute(&made).unwrap();

        let none: Option<String> = None;
        let nobody = Some("nobody".to_owned());
        let object = Some("object 7".to_owned());
        let third = Some("t3".to_owned());
        let (whole, of_object) = (
            super::CHAIN_BACK_ALL_TENANTS,
            super::CHAIN_BACK_OF_OBJECT_ALL_TENANTS,
        );
        for (statement, tenant, object, client, index) in [
            (whole, &none, &none, &none, "audit_seq"),
            (whole, &none, &none, &nobody, "audit_seq"),
            (whole, &third, &none, &none, "audit_seq"),
            (of_object, &none, &object, &none, "audit_by_object"),
            (of_object, &third, &object, &none, "audit_by_object"),
        ] {
            let explained = format!("EXPLAIN (ANALYZE, BUFFERS) {statement}");
            let (request, time) = (None::<Vec<u8>>, None::<SystemTime>);
            let rows = catalogue.look(|on| {
                let piece = i64::from(PIECE_BACK);
                on.query(
                    &explained,
                    &[
                        &i64::MAX,
                        &piece,
                        &50_i64,
                        object,
                        client,
                        &none,
                        &none,
                        &none,
                        &request,
                        &time,
                        &time,
                        tenant,
                    ],
                )
            });
            let plan: Vec<String> = rows.unwrap().iter().map(|row| row.get(0)).collect();
            let plan = plan.join("\n");
            println!("{plan}\n");
            assert!(
                plan.contains(index) && !plan.contains("Seq Scan on audit"),
                "{plan}"
            );
        }

        let search = |object: &Option<String>, client: &Option<String>| AuditSearch {
            object: object.clone(),
            client: client.clone(),
            ..AuditSearch::default()
        };
        let back = |search: &AuditSearch, look_at: u32| {
            let began = Instant::now();
            let found = store.audit_back(search, None, 50, look_at).unwrap();
            println!(
                "{} lines, {} looked at: {:?}",
                found.lines.len(),
                found.looked_at,
                began.elapsed()
            );
            (found.lines.len(), found.looked_at, found.more)
        };
        assert_eq!(back(&search(&none, &none), 100_000), (50, 50, true));
        assert_eq!(
            back(&search(&none, &nobody), 100_000),
            (0, LINES.into(), false)
        );
        assert_eq!(back(&search(&none, &nobody), 25_000), (0, 25_000, true));
        // Of a tenant, the one it has.
        let of_third = AuditSearch {
            tenant: third,
            ..search(&object, &none)
        };
        assert_eq!(back(&of_third, 25_000), (1, 1, false));
        // Its twelve, each of a tenant, the oldest far beyond what is looked at. One that has too many
        // for that is looked for as the rest.
        assert_eq!(back(&search(&object, &none), 25_000), (12, 12, false));
        assert_eq!(back(&search(&object, &none), 11), (0, 11, true));
        // Nobody goes back to the beginning for what is of today.
        let late = AuditSearch {
            from: Some(SystemTime::now() - Duration::from_secs(20)),
            ..search(&none, &nobody)
        };
        assert_eq!(back(&late, 100_000), (0, PIECE_BACK.into(), false));
    }
}
