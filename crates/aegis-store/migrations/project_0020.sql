-- How Repeater follows redirects (0.12.0). `follow` is when it follows one
-- on its own after a send: never, only to the same host, or wherever the
-- scope allows. Each hop is a send of its own, checked against the scope and
-- paced like any other, and at most `project.max_redirects` hops follow one
-- send. `cookies` is whether cookies a redirect sets go with the next hop.
-- A project archive's choice arrives as never and off (ADR-0041 rule 6).
--
-- Additive; migrations/down/project_0020.sql takes it back to 19.
CREATE TABLE repeater_settings (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    follow  TEXT NOT NULL DEFAULT 'never' CHECK (follow IN ('never', 'same_host', 'in_scope')),
    cookies INTEGER NOT NULL DEFAULT 0 CHECK (cookies IN (0, 1))
);
INSERT INTO repeater_settings (id) VALUES (1);
