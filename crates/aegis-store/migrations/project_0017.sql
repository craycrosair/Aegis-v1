-- Upstream proxies and the rules that choose them (ADR-0044, 0.12.0).
--
-- upstream_proxy: what the operator configured. No password or user name is
-- stored here; has_credentials only says that the desktop keyring holds them,
-- so a project archive (ADR-0041) carries the settings and never the secret.
--
-- upstream_rule: tried in position order; the first that matches a target
-- decides. upstream_id NULL means "connect directly". A proxy that a rule
-- still names cannot be deleted.
--
-- exchange.upstream: the name of the upstream that carried an exchange, NULL
-- for a direct connection and for everything recorded before 0.12.0.
--
-- Additive; migrations/down/project_0017.sql takes it back to 16.
CREATE TABLE upstream_proxy (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
    kind TEXT NOT NULL CHECK (kind IN ('http', 'https', 'socks5')),
    host TEXT NOT NULL CHECK (length(host) BETWEEN 1 AND 253),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    allow_cleartext_credentials INTEGER NOT NULL DEFAULT 0
        CHECK (allow_cleartext_credentials IN (0, 1)),
    has_credentials INTEGER NOT NULL DEFAULT 0 CHECK (has_credentials IN (0, 1))
);

CREATE TABLE upstream_rule (
    position INTEGER PRIMARY KEY CHECK (position >= 0),
    host_match TEXT NOT NULL CHECK (host_match IN ('any', 'exact', 'domain')),
    host TEXT NOT NULL CHECK (length(host) <= 253),
    port INTEGER CHECK (port IS NULL OR port BETWEEN 1 AND 65535),
    upstream_id INTEGER REFERENCES upstream_proxy (id) ON DELETE RESTRICT
);

ALTER TABLE exchange ADD COLUMN upstream TEXT CHECK (upstream IS NULL OR length(upstream) <= 64);
