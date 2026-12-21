-- How long an exchange waited in Intercept for the operator (requests and
-- responses together), in milliseconds; NULL when it was never held.
-- duration_ms stays the total from first byte to last, so the time the
-- server took is duration_ms - hold_ms (F-09: operator wait is not latency).
-- Additive; migrations/down/project_0015.sql takes it back to 14.
ALTER TABLE exchange ADD COLUMN hold_ms INTEGER CHECK (hold_ms IS NULL OR hold_ms >= 0);

-- HTTP history and the Dashboard list and count proxied traffic only
-- (source = 'proxy' AND tool IS NULL) every few seconds. Without an index
-- that read scanned the whole table: 14 ms at 50,000 exchanges, growing
-- with the project (docs/releases/0.12.0/PERFORMANCE.md).
CREATE INDEX exchange_source ON exchange (source, tool, started_at);
