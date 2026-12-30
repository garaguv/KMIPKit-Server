-- Schema change 17: what a tenant remembers of a key when its object is gone
-- (docs/decisions/0118-what-is-held-of-keys-and-certificates-that-went-out.md).

-- One row per hash. No row is ever removed, and none names an object nor a client.
-- The server writes them whenever it writes an object.
CREATE TABLE key_facts (
    tenant text NOT NULL,
    -- Of a public key; of the issuer and the serial number of a certificate; or of
    -- what a key was derived from. In hexadecimal.
    hash text NOT NULL,
    -- 1: the private half is or was here. 2: the public half is or was trusted to
    -- take keys out. Whichever came first: the other does not come.
    half smallint CHECK (half IN (1, 2)),
    -- The key was compromised, or the certificate revoked.
    revoked boolean NOT NULL DEFAULT false,
    -- What the keys that were derived so are for.
    made_for text,
    CONSTRAINT key_facts_one PRIMARY KEY (tenant, hash)
);

-- The hash of a key of RSA is of its modulus alone from now on. The server writes
-- all of them again before it serves, and with each what it says of its key.
DELETE FROM attributes WHERE name = 'y:Public Key Hash';
