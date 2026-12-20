-- WebSocket messages, kept with the exchange whose request upgraded to
-- WebSocket (research work package B1). Payloads are unmasked and, where the
-- connection used permessage-deflate, inflated; at most 1 MiB is kept.
CREATE TABLE ws_message (
    id             INTEGER PRIMARY KEY,
    exchange_id    INTEGER NOT NULL REFERENCES exchange(id) ON DELETE CASCADE,
    from_client    INTEGER NOT NULL CHECK (from_client IN (0, 1)),
    kind           TEXT NOT NULL CHECK (kind IN ('text', 'binary', 'close', 'ping', 'pong')),
    payload        BLOB NOT NULL,
    size           INTEGER NOT NULL,
    truncated      INTEGER NOT NULL CHECK (truncated IN (0, 1)),
    compressed     INTEGER NOT NULL CHECK (compressed IN (0, 1)),
    inflate_failed INTEGER NOT NULL CHECK (inflate_failed IN (0, 1)),
    lost_before    INTEGER NOT NULL DEFAULT 0,
    at             INTEGER NOT NULL
);

CREATE INDEX ws_message_exchange ON ws_message (exchange_id, id);
