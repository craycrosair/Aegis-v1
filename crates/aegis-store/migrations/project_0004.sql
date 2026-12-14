-- Environments: named sets of variables that Repeater puts into a request as
-- it is sent. At most one is active.
CREATE TABLE environment (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    name   TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
    active INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0, 1))
);
CREATE UNIQUE INDEX environment_one_active ON environment(active) WHERE active = 1;

CREATE TABLE environment_variable (
    environment_id INTEGER NOT NULL REFERENCES environment(id) ON DELETE CASCADE,
    position       INTEGER NOT NULL,
    name           TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    value          TEXT NOT NULL CHECK (length(CAST(value AS BLOB)) <= 65536),
    secret         INTEGER NOT NULL CHECK (secret IN (0, 1)),
    PRIMARY KEY (environment_id, name)
) WITHOUT ROWID;
