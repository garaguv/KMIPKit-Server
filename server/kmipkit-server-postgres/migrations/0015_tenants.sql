-- Schema change 15: several tenants in one catalogue
-- (docs/decisions/0089-tenants.md).

-- One row per tenant. Nothing is added to one that is not here, or that was
-- closed: the statements that add an object or begin a creation ask it. No row is ever
-- removed: the audit trail has lines of that name, and nobody else is to be
-- called so.
CREATE TABLE tenants (
    -- With no space in it: `attributes_by_text`, below, puts one after it.
    name text CONSTRAINT tenants_name PRIMARY KEY
        CHECK (name ~ '^[A-Za-z0-9._-]{1,64}$'),
    added_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- Since when it is being removed. NULL: it is in use.
    closed_at timestamptz
);
-- The one of a client whose configuration says none.
INSERT INTO tenants (name) VALUES ('default');

-- An identifier is of one object of its tenant, and no longer of the whole
-- catalogue: the client of an Import chooses it, and must not find out what
-- another tenant has. `objects_tenant_id` is the key from now on.
ALTER TABLE objects DROP CONSTRAINT objects_id;
ALTER TABLE attributes
    DROP CONSTRAINT attributes_position,
    ADD CONSTRAINT attributes_position PRIMARY KEY (tenant, object_id, position);

-- An operation of one tenant never waits for that of another at an object with
-- the same identifier.
DROP INDEX journal_one_open;
CREATE UNIQUE INDEX journal_one_open ON journal (tenant, object_id) WHERE phase = 'open';

-- A search by a text reads the rows of its tenant alone. Before, how long it
-- took told how many the others had with that text. A hash has one column.
DROP INDEX attributes_by_text;
CREATE INDEX attributes_by_text ON attributes USING hash ((tenant || ' ' || text_key));
DROP STATISTICS attributes_texts;
CREATE STATISTICS attributes_texts (mcv) ON name, (tenant || ' ' || text_key) FROM attributes;
-- What PostgreSQL knows of an expression it learns here, and by itself only after many
-- rows change: until then a search by a text could walk all the objects.
ANALYZE attributes;

-- The changes are read of all the tenants at once, and a transaction is of one.
ALTER TABLE changes
    DROP CONSTRAINT changes_one,
    ADD CONSTRAINT changes_one PRIMARY KEY (xid, place);
