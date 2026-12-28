-- Schema change 13: a catalogue knows which backend its keys are in
-- (docs/decisions/0090-contract-0-4.md).

-- What the backend calls itself. Empty until one says it.
ALTER TABLE meta ADD COLUMN backend text;
