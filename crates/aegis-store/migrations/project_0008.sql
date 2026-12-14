-- Passive and active scan findings. One row per kind of issue at a host and
-- path, so a repeated observation updates the existing finding rather than
-- piling up. `exchange_id` points at the exchange the issue was found in, when
-- it came from one; it is cleared if that exchange is removed.
CREATE TABLE scan_finding (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high')),
    confidence  TEXT NOT NULL CHECK (confidence IN ('tentative', 'firm', 'certain')),
    title       TEXT NOT NULL,
    detail      TEXT NOT NULL,
    remediation TEXT NOT NULL,
    host        TEXT NOT NULL,
    path        TEXT NOT NULL,
    exchange_id INTEGER REFERENCES exchange(id) ON DELETE SET NULL,
    evidence    TEXT,
    created_at  INTEGER NOT NULL,
    UNIQUE (kind, host, path)
);

CREATE INDEX scan_finding_severity ON scan_finding (severity, id);
