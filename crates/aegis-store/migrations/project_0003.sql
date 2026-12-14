-- M3 annotations: the operator's comment, highlight colour and tags on an
-- exchange. `note` stays Aegis's own connection notes.

ALTER TABLE exchange ADD COLUMN comment TEXT;
ALTER TABLE exchange ADD COLUMN highlight TEXT
    CHECK (highlight IN ('red', 'orange', 'yellow', 'green', 'cyan', 'blue', 'pink', 'gray'));

CREATE INDEX exchange_highlight ON exchange(highlight, started_at) WHERE highlight IS NOT NULL;

CREATE TABLE exchange_tag (
    exchange_id INTEGER NOT NULL REFERENCES exchange(id) ON DELETE CASCADE,
    tag         TEXT NOT NULL CHECK (length(tag) BETWEEN 1 AND 40),
    PRIMARY KEY (exchange_id, tag)
) WITHOUT ROWID;
CREATE INDEX exchange_tag_by_tag ON exchange_tag(tag, exchange_id);
