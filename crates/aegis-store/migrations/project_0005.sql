-- Access roles: the headers that make a request come from another user (a
-- session cookie, a bearer token) or from nobody. An empty value removes the
-- header.
CREATE TABLE access_role (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64)
);

CREATE TABLE access_role_header (
    role_id  INTEGER NOT NULL REFERENCES access_role(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    name     TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    value    TEXT NOT NULL CHECK (length(CAST(value AS BLOB)) <= 16384),
    PRIMARY KEY (role_id, position)
) WITHOUT ROWID;
