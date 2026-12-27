-- Schema change 9: how many times each object was used
-- (docs/decisions/0078-the-rest-of-the-baseline-server.md).

-- The counters of KMIP 3.0, section 4.13. Not a row of `attributes`: every use
-- of a key writes one, and a use is no change of the object. No row is zero.
CREATE TABLE counters (
    tenant text NOT NULL,
    object_id text NOT NULL,
    -- The name of the attribute.
    name text NOT NULL,
    uses bigint NOT NULL,
    CONSTRAINT counters_one PRIMARY KEY (tenant, object_id, name),
    CONSTRAINT counters_object FOREIGN KEY (tenant, object_id)
        REFERENCES objects (tenant, id) ON DELETE CASCADE
);

-- What was done before there were counters is in the audit trail.
INSERT INTO counters (tenant, object_id, name, uses)
SELECT audit.tenant, object_id, operation || ' Counter', count(*)
FROM audit JOIN objects ON objects.tenant = audit.tenant AND objects.id = audit.object_id
WHERE operation IN ('Encrypt', 'Decrypt', 'Sign', 'Signature Verify')
    AND outcome LIKE 'success%'
GROUP BY audit.tenant, object_id, operation;
