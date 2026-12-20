-- B2: Per-project cookie jar, login/refresh macros, and session-handling rules.
CREATE TABLE cookie_jar (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    domain     TEXT NOT NULL CHECK (length(domain) BETWEEN 1 AND 255),
    path       TEXT NOT NULL CHECK (length(path) BETWEEN 1 AND 1024),
    name       TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
    value      TEXT NOT NULL CHECK (length(CAST(value AS BLOB)) <= 16384),
    secure     INTEGER NOT NULL DEFAULT 0 CHECK (secure IN (0, 1)),
    http_only  INTEGER NOT NULL DEFAULT 0 CHECK (http_only IN (0, 1)),
    expires_at INTEGER,
    updated_at INTEGER NOT NULL,
    UNIQUE (domain, path, name)
);

CREATE TABLE session_macro (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64)
);

CREATE TABLE session_macro_step (
    macro_id  INTEGER NOT NULL REFERENCES session_macro(id) ON DELETE CASCADE,
    position  INTEGER NOT NULL,
    scheme    TEXT NOT NULL CHECK (scheme IN ('http', 'https')),
    host      TEXT NOT NULL CHECK (length(host) BETWEEN 1 AND 255),
    port      INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol  TEXT NOT NULL CHECK (protocol IN ('http1', 'http2')),
    request   TEXT NOT NULL CHECK (length(CAST(request AS BLOB)) <= 262144),
    PRIMARY KEY (macro_id, position)
) WITHOUT ROWID;

CREATE TABLE session_macro_extractor (
    macro_id      INTEGER NOT NULL,
    step_position INTEGER NOT NULL,
    position      INTEGER NOT NULL,
    name          TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    source        TEXT NOT NULL CHECK (source IN ('header', 'body_regex', 'input_field')),
    pattern       TEXT NOT NULL CHECK (length(pattern) BETWEEN 1 AND 1024),
    PRIMARY KEY (macro_id, step_position, position),
    FOREIGN KEY (macro_id, step_position) REFERENCES session_macro_step(macro_id, position) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE session_rule (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    position            INTEGER NOT NULL,
    enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    name                TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
    host_pattern        TEXT NOT NULL DEFAULT '' CHECK (length(host_pattern) <= 255),
    apply_repeater      INTEGER NOT NULL DEFAULT 1 CHECK (apply_repeater IN (0, 1)),
    apply_scanner       INTEGER NOT NULL DEFAULT 1 CHECK (apply_scanner IN (0, 1)),
    apply_intruder      INTEGER NOT NULL DEFAULT 1 CHECK (apply_intruder IN (0, 1)),
    apply_crawler       INTEGER NOT NULL DEFAULT 1 CHECK (apply_crawler IN (0, 1)),
    use_cookie_jar      INTEGER NOT NULL DEFAULT 1 CHECK (use_cookie_jar IN (0, 1)),
    macro_id            INTEGER REFERENCES session_macro(id) ON DELETE SET NULL,
    refresh_before_send INTEGER NOT NULL DEFAULT 0 CHECK (refresh_before_send IN (0, 1)),
    validity_statuses   TEXT NOT NULL DEFAULT '',
    validity_redirect   TEXT,
    validity_body       TEXT
);
