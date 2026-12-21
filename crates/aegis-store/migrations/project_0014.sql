-- Scan issues by logical identity (0.12.0). Before this, one row of
-- scan_finding stood for a kind of issue at a host and a request target with
-- its query string, so one vulnerable parameter seen under five query strings
-- was five findings, and two cookies with the same weakness on one page were
-- one. Now an issue is one root cause at one place, and every sighting of it
-- is an occurrence that keeps its own exchange, target and evidence.
--
-- Additive: no existing row is changed or removed. scan_finding stays and the
-- store keeps writing it exactly as before, so `migrations/down/project_0014.sql`
-- takes a project back to schema 13 with nothing lost. Nothing in this build
-- reads scan_finding except the one-time import of its rows into these tables.

CREATE TABLE scan_issue (
    id           INTEGER PRIMARY KEY,
    -- kind, origin, normalised path and point joined into one key; see
    -- `scan::identity` in aegis-store.
    identity     TEXT NOT NULL UNIQUE,
    kind         TEXT NOT NULL,
    -- The strongest severity and confidence among the occurrences, with the
    -- title, detail, evidence and exchange of the occurrence that set them.
    severity     TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high')),
    confidence   TEXT NOT NULL CHECK (confidence IN ('tentative', 'firm', 'certain')),
    title        TEXT NOT NULL,
    detail       TEXT NOT NULL,
    remediation  TEXT NOT NULL,
    -- Empty, and port NULL, when not known (a pre-0.12.0 finding whose
    -- exchange was deleted).
    scheme       TEXT NOT NULL CHECK (scheme IN ('', 'http', 'https')),
    host         TEXT NOT NULL,
    port         INTEGER CHECK (port BETWEEN 1 AND 65535),
    -- Without the query string; empty for an issue about the whole origin.
    path         TEXT NOT NULL,
    point_kind   TEXT CHECK (point_kind IN ('param', 'header', 'cookie', 'json', 'path_segment', 'xml')),
    point_name   TEXT,
    exchange_id  INTEGER REFERENCES exchange (id) ON DELETE SET NULL,
    evidence     TEXT,
    -- Sightings past the per-issue cap: counted, not kept.
    dropped      INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    CHECK ((point_kind IS NULL) = (point_name IS NULL))
);
CREATE INDEX scan_issue_severity ON scan_issue (severity, id);

CREATE TABLE scan_occurrence (
    id            INTEGER PRIMARY KEY,
    issue_id      INTEGER NOT NULL REFERENCES scan_issue (id) ON DELETE CASCADE,
    -- The exchange, the request target and the point, joined; a repeat of the
    -- same sighting updates its row.
    key           TEXT NOT NULL,
    exchange_id   INTEGER REFERENCES exchange (id) ON DELETE SET NULL,
    -- The request target as sent, query string included.
    target        TEXT NOT NULL,
    severity      TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high')),
    confidence    TEXT NOT NULL CHECK (confidence IN ('tentative', 'firm', 'certain')),
    detail        TEXT NOT NULL,
    evidence      TEXT,
    first_seen_at INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    UNIQUE (issue_id, key)
);
CREATE INDEX scan_occurrence_exchange ON scan_occurrence (exchange_id);

-- Whether scan_finding's rows have been brought into the tables above. The
-- import runs in Rust (the identity needs the scanner's rules), once, when the
-- project is next opened.
CREATE TABLE scan_import (
    id   INTEGER PRIMARY KEY CHECK (id = 1),
    done INTEGER NOT NULL CHECK (done IN (0, 1))
);
INSERT INTO scan_import (id, done) VALUES (1, 0);
