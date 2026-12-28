-- Schema change 12: what changed in the objects, for the clients that listen to
-- any node (docs/decisions/0084-the-listeners-of-several-nodes.md).

CREATE TABLE changes (
    tenant text NOT NULL,
    -- The transaction that made the change, and its place among those it made.
    -- A listener reads up to the oldest transaction that goes on, so that one
    -- that is saved late is not skipped.
    xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    place integer NOT NULL,
    object text NOT NULL,
    -- The names of the attributes that have another value, and of those that
    -- have none now. Never a value: it is read when a client is told.
    changed text[] NOT NULL,
    gone text[] NOT NULL,
    -- The object is new and replaces this one.
    replaced text,
    CONSTRAINT changes_one PRIMARY KEY (tenant, xid, place)
);
