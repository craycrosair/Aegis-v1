-- The Organizer: requests a tester set aside to work through, with their own
-- title, note and state. The request is kept by reference to its exchange, and
-- the key details are copied so the row still reads if that exchange is later
-- removed from history.
CREATE TABLE organizer_item (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    exchange_id INTEGER REFERENCES exchange(id) ON DELETE SET NULL,
    scheme      TEXT NOT NULL CHECK (scheme IN ('http', 'https')),
    method      TEXT NOT NULL,
    host        TEXT NOT NULL,
    path        TEXT NOT NULL,
    status      INTEGER,
    title       TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'in_progress', 'done')),
    created_at  INTEGER NOT NULL
);

CREATE INDEX organizer_item_created ON organizer_item (id);
