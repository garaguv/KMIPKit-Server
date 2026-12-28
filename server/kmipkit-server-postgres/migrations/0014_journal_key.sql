-- Schema change 14: a row of the journal knows the key it is to destroy.

-- The reference of a key that an object no longer has, because another took its
-- place: a key that has no label is found by nothing else. Empty in any other
-- row, and in one that ended.
ALTER TABLE journal ADD COLUMN key_ref bytea;
