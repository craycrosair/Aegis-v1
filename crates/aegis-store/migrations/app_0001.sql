-- Registry of projects and the audit log. One per installation.
CREATE TABLE project (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE COLLATE NOCASE,
    created_at     INTEGER NOT NULL,          -- Unix milliseconds, UTC
    archived       INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1)),
    last_opened_at INTEGER
);

-- Append-only. Kept here, not in project databases, so it outlives deleted
-- projects. Never holds header values, bodies, URLs or other request content.
CREATE TABLE audit_log (
    id           INTEGER PRIMARY KEY,
    at           INTEGER NOT NULL,
    actor        TEXT NOT NULL CHECK (actor IN ('operator', 'agent', 'system')),
    action       TEXT NOT NULL,               -- operation type
    project_id   TEXT,                        -- no foreign key on purpose
    operation_id TEXT,
    approval_ref TEXT,
    outcome      TEXT NOT NULL CHECK (outcome IN ('ok', 'denied', 'failed'))
);
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
