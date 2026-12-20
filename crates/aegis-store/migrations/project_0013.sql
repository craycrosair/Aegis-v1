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

-- Callbacks pulled from the server that carry a token this project handed
-- out (others are counted, not kept: they belong to other engagements).
CREATE TABLE oob_interaction (
    id          INTEGER PRIMARY KEY,
    poll_url    TEXT NOT NULL,
    -- The server's start: its ids begin again at 1 each time it starts.
    instance    TEXT NOT NULL,
    server_id   INTEGER NOT NULL,
    protocol    TEXT NOT NULL CHECK (protocol IN ('dns', 'http', 'https')),
    at          INTEGER NOT NULL,
    source      TEXT NOT NULL,
    token       TEXT NOT NULL,
    detail      TEXT NOT NULL,
    payload_id  INTEGER NOT NULL REFERENCES oob_payload (id) ON DELETE CASCADE,
    pulled_at   INTEGER NOT NULL,
    UNIQUE (poll_url, instance, server_id)
);
CREATE INDEX oob_interaction_payload ON oob_interaction (payload_id);

-- How far this project has read each server's log, per server start.
CREATE TABLE oob_cursor (
    poll_url    TEXT PRIMARY KEY,
    instance    TEXT NOT NULL,
    last_id     INTEGER NOT NULL
);
