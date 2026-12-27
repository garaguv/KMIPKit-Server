-- Schema change 11: the tickets of Login, which every node takes
-- (docs/decisions/0083-the-tickets-of-login-in-the-catalogue.md).

CREATE TABLE tickets (
    tenant text NOT NULL,
    -- The SHA-256 of the value. The value is in no place.
    value bytea NOT NULL,
    client text NOT NULL,
    -- The SHA-256 of the certificate of the connection that logged in.
    certificate bytea NOT NULL,
    -- No user: a client that has none.
    user_name text,
    -- The SHA-256 of the verifier the user had, with its salt. Not of the
    -- password. None: a user with no password.
    verifier bytea,
    -- When it is over, and until when it is remembered that there was one.
    until timestamptz NOT NULL,
    forget timestamptz NOT NULL,
    -- How many requests it is still good for, if there is a limit.
    uses_left bigint CHECK (uses_left >= 0),
    CONSTRAINT tickets_one PRIMARY KEY (tenant, value)
);
