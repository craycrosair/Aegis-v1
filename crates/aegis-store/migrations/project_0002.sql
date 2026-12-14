-- M1 capture: bodies, edits, connection notes, full-text search over headers
-- and text bodies, intercept settings and Repeater tabs.

ALTER TABLE exchange ADD COLUMN note TEXT;
-- Exact bytes as first received, when the operator edited the message in
-- Intercept before it was forwarded.
ALTER TABLE exchange ADD COLUMN original_request BLOB;
ALTER TABLE exchange ADD COLUMN original_response BLOB;

CREATE INDEX exchange_mime  ON exchange(mime, started_at);
CREATE INDEX exchange_scope ON exchange(in_scope, started_at);

-- Bytes held in the body table, against the per-project cap (ADR-0014).
ALTER TABLE project ADD COLUMN body_bytes INTEGER NOT NULL DEFAULT 0;

-- URL, headers and text bodies, decoded. rowid = exchange.id.
CREATE VIRTUAL TABLE exchange_text_fts USING fts5(
    text, content='', contentless_delete=1, tokenize='trigram');
-- The response half is indexed at -id (capture.rs).
CREATE TRIGGER exchange_text_fts_cleanup AFTER DELETE ON exchange BEGIN
    DELETE FROM exchange_text_fts WHERE rowid = old.id;
    DELETE FROM exchange_text_fts WHERE rowid = -old.id;
END;

CREATE TABLE intercept_settings (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    requests  INTEGER NOT NULL DEFAULT 0 CHECK (requests IN (0, 1)),
    responses INTEGER NOT NULL DEFAULT 0 CHECK (responses IN (0, 1))
);
INSERT INTO intercept_settings (id) VALUES (1);

CREATE TABLE repeater_tab (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    position      INTEGER NOT NULL,
    title         TEXT NOT NULL,
    scheme        TEXT NOT NULL CHECK (scheme IN ('http', 'https')),
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol      TEXT NOT NULL CHECK (protocol IN ('http1', 'http2')),
    request       BLOB NOT NULL,
    update_length INTEGER NOT NULL DEFAULT 1 CHECK (update_length IN (0, 1)),
    last_exchange INTEGER REFERENCES exchange(id) ON DELETE SET NULL
);
CREATE TRIGGER repeater_tab_limit BEFORE INSERT ON repeater_tab
WHEN (SELECT COUNT(*) FROM repeater_tab) >= 100
BEGIN SELECT RAISE(ABORT, 'too many repeater tabs'); END;
