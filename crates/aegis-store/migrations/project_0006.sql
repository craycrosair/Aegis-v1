-- Match and replace: rules the proxy applies to requests and responses as
-- they pass, in order. Saved as a whole list.
CREATE TABLE match_rule (
    position    INTEGER PRIMARY KEY,
    enabled     INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    target      TEXT NOT NULL CHECK (target IN ('request_head', 'request_body', 'response_head', 'response_body')),
    is_regex    INTEGER NOT NULL CHECK (is_regex IN (0, 1)),
    pattern     TEXT NOT NULL CHECK (length(CAST(pattern AS BLOB)) <= 4096),
    replacement TEXT NOT NULL CHECK (length(CAST(replacement AS BLOB)) <= 16384),
    comment     TEXT NOT NULL CHECK (length(comment) <= 200)
);
