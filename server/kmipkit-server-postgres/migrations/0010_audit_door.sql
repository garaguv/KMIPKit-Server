-- Schema change 10: the door of an audit line
-- (docs/decisions/0077-kmip-over-https.md).

-- The door the request came by and the encoding of its messages: 'tls ttlv',
-- 'https ttlv', 'https json' or 'https xml'. NULL: the line is of no request,
-- or is from before this change. The hash of a line that has it is made in
-- another way, and says so (docs/audit.md).
ALTER TABLE audit ADD COLUMN door text;
