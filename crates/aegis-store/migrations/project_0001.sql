-- One database per project.
CREATE TABLE project (
    id             TEXT PRIMARY KEY,          -- must match the directory name
    scope_revision INTEGER NOT NULL DEFAULT 0,
    rate_per_sec   REAL NOT NULL CHECK (rate_per_sec BETWEEN 0.1 AND 100),
    max_redirects  INTEGER NOT NULL CHECK (max_redirects BETWEEN 0 AND 20),
    timeout_secs   INTEGER NOT NULL CHECK (timeout_secs BETWEEN 1 AND 300)
);

CREATE TABLE scope_rule (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    action        TEXT NOT NULL CHECK (action IN ('include', 'exclude')),
    scheme        TEXT CHECK (scheme IN ('http', 'https')),   -- NULL = both
    host_kind     TEXT NOT NULL CHECK (host_kind IN ('exact', 'subdomains', 'cidr')),
    host          TEXT NOT NULL,
    port          INTEGER CHECK (port BETWEEN 1 AND 65535),   -- NULL = any
    path_prefix   TEXT,                                       -- NULL = any
    allow_private INTEGER NOT NULL DEFAULT 0 CHECK (allow_private IN (0, 1)),
    note          TEXT,
    CHECK (action = 'include' OR allow_private = 0)
);

-- Enforced here so that two additions at once cannot both slip past the limit.
CREATE TRIGGER scope_rule_limit BEFORE INSERT ON scope_rule
WHEN (SELECT COUNT(*) FROM scope_rule) >= 500
BEGIN SELECT RAISE(ABORT, 'too many scope rules'); END;

-- Bodies are stored once per content hash and are never indexed for search.
CREATE TABLE body (
    sha256    BLOB PRIMARY KEY,
    size      INTEGER NOT NULL,
    truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
    data      BLOB NOT NULL
);

CREATE TABLE exchange (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,        -- capture order
    source        TEXT NOT NULL CHECK (source IN ('proxy', 'repeater', 'operation', 'import')),
    redirect_of   INTEGER REFERENCES exchange(id) ON DELETE SET NULL,
    started_at    INTEGER NOT NULL,
    duration_ms   INTEGER,
    scheme        TEXT NOT NULL CHECK (scheme IN ('http', 'https')),
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    remote_ip     TEXT,
    http_version  TEXT NOT NULL,
    method        TEXT NOT NULL,
    path          TEXT NOT NULL,                            -- request target as text
    status        INTEGER,
    mime          TEXT,
    request_size  INTEGER NOT NULL,
    response_size INTEGER,
    request_head  BLOB NOT NULL,                            -- exact bytes
    response_head BLOB,
    request_body  BLOB REFERENCES body(sha256),
    response_body BLOB REFERENCES body(sha256),
    in_scope      INTEGER NOT NULL CHECK (in_scope IN (0, 1)),
    error         TEXT
);
-- Chosen by measurement: docs/evidence/wp2/P4.md.
CREATE INDEX exchange_time   ON exchange(started_at);
CREATE INDEX exchange_host   ON exchange(host, started_at);
CREATE INDEX exchange_method ON exchange(method, started_at);
CREATE INDEX exchange_status ON exchange(status, started_at);
CREATE INDEX exchange_redirect ON exchange(redirect_of);

-- Substring and path-prefix search over URLs only. rowid = exchange.id.
-- There is deliberately no index on path: sorting its matches by time was slow.
CREATE VIRTUAL TABLE exchange_url_fts USING fts5(
    url, content='', contentless_delete=1, tokenize='trigram');
CREATE TRIGGER exchange_url_fts_cleanup AFTER DELETE ON exchange BEGIN
    DELETE FROM exchange_url_fts WHERE rowid = old.id;
END;
