-- SEC-3: tamper-evident audit hash chain and bounded rotation archives.
ALTER TABLE audit_log ADD COLUMN prev_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_log ADD COLUMN entry_hash TEXT NOT NULL DEFAULT '';

CREATE TABLE audit_chain_state (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    last_id       INTEGER NOT NULL DEFAULT 0,
    last_hash     TEXT NOT NULL DEFAULT '',
    legacy_max_id INTEGER NOT NULL DEFAULT 0
);

INSERT INTO audit_chain_state (id, last_id, last_hash, legacy_max_id)
SELECT 1, COALESCE((SELECT MAX(id) FROM audit_log), 0), '', COALESCE((SELECT MAX(id) FROM audit_log), 0);

CREATE TABLE audit_archive (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    min_id      INTEGER NOT NULL,
    max_id      INTEGER NOT NULL,
    entry_count INTEGER NOT NULL,
    first_at    INTEGER NOT NULL,
    last_at     INTEGER NOT NULL,
    first_hash  TEXT NOT NULL,
    last_hash   TEXT NOT NULL,
    file_name   TEXT NOT NULL UNIQUE,
    file_sha256 TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);

CREATE TRIGGER audit_archive_no_update BEFORE UPDATE ON audit_archive
BEGIN SELECT RAISE(ABORT, 'audit_archive is append-only'); END;
CREATE TRIGGER audit_archive_no_delete BEFORE DELETE ON audit_archive
BEGIN SELECT RAISE(ABORT, 'audit_archive is append-only'); END;

CREATE TABLE audit_rotation_gate (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    allow_until_id INTEGER
);

DROP TRIGGER IF EXISTS audit_log_no_delete;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
WHEN (SELECT allow_until_id FROM audit_rotation_gate WHERE id = 1) IS NULL
  OR OLD.id > (SELECT allow_until_id FROM audit_rotation_gate WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
