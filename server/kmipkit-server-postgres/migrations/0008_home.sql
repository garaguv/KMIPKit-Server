-- Schema change 8: a catalogue knows where it is
-- (docs/decisions/0068-a-catalogue-that-was-restored.md).

-- The place somebody last accepted the catalogue in: the PostgreSQL, the
-- database, the table of the objects and the timeline (`HERE` in sql.rs). A
-- copy that is restored brings the place of the original with it, and that is
-- how it is known. Empty: somebody said that it was restored. The program
-- writes it, in the start that makes this change.
ALTER TABLE meta ADD COLUMN home text;
