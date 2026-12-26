-- Schema change 7: a key whose label in the backend is not the identifier of
-- its object (docs/decisions/0065-import-and-export.md).

-- The label of the key in the backend, when it is not the identifier of the
-- object: the client of an Import chooses the identifier, and the server the
-- label. NULL: it is the identifier.
ALTER TABLE objects ADD COLUMN key_label text;

-- To find the object of a key the backend has.
CREATE INDEX objects_by_label ON objects (key_label) WHERE key_label IS NOT NULL;

-- The same, of the key an operation is about.
ALTER TABLE journal ADD COLUMN key_label text;

-- 'replace': the key of an object an Import replaced is to be destroyed.
ALTER TABLE journal DROP CONSTRAINT journal_kind_check;
ALTER TABLE journal ADD CONSTRAINT journal_kind_check CHECK
    (kind IN ('create', 'import', 'destroy', 'state', 'attributes', 'replace'));
