-- The out-of-band (Collaborator) client, research work package C4 under
-- ADR-0038. The poll secret is in the OS keyring, never here.
CREATE TABLE oob_settings (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    enabled        INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    poll_url       TEXT NOT NULL DEFAULT '',
    payload_domain TEXT NOT NULL DEFAULT ''
);
INSERT INTO oob_settings (id) VALUES (1);

-- Every token handed out, so a callback can be traced to what carried it.
CREATE TABLE oob_payload (
    id          INTEGER PRIMARY KEY,
    token       TEXT NOT NULL UNIQUE,
    domain      TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    exchange_id INTEGER REFERENCES exchange (id) ON DELETE SET NULL,
    -- The scanner check that planted it (its finding kind), or NULL when the
    -- operator asked for it on the Collaborator screen.
    probe       TEXT,
    -- The parameter it was placed in, for a scanner payload.
    point       TEXT,
    note        TEXT
);

-- Every callback pulled from the server, stored before it is matched.
CREATE TABLE oob_interaction (
    id          INTEGER PRIMARY KEY,
    server_id   INTEGER NOT NULL,
    poll_url    TEXT NOT NULL,
    protocol    TEXT NOT NULL CHECK (protocol IN ('dns', 'http', 'https')),
    at          INTEGER NOT NULL,
    source      TEXT NOT NULL,
    token       TEXT,
    detail      TEXT NOT NULL,
    payload_id  INTEGER REFERENCES oob_payload (id) ON DELETE SET NULL,
    pulled_at   INTEGER NOT NULL,
    UNIQUE (poll_url, server_id)
);
CREATE INDEX oob_interaction_token ON oob_interaction (token);
