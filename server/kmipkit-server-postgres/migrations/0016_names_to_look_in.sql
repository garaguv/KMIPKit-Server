-- Schema change 16: a part of a name is looked for in the row of its object
-- (docs/decisions/0106-a-list-that-is-filtered-and-looks-by-itself.md).

-- The names of an object in small letters, one after another with U+001F between
-- them: the first 65536 characters of them all. NULL: it has none. No index finds
-- a part of a text without an extension that not every server has, so all the
-- names are read; in the table of the attributes they are one row in twenty, each
-- in a page of its own. The server writes them whenever it writes the object.
ALTER TABLE objects ADD COLUMN names_lower text;

UPDATE objects o SET names_lower = n.names
FROM (SELECT tenant, object_id,
        lower(left(string_agg(text_key, U&'\001F' ORDER BY position), 65536)
            COLLATE pg_catalog.pg_c_utf8) AS names
    FROM attributes WHERE name = 'Name' AND text_key IS NOT NULL
    GROUP BY tenant, object_id) n
WHERE n.tenant = o.tenant AND n.object_id = o.id;
