-- How long an exchange waited in Intercept for the operator (requests and
-- responses together), in milliseconds; NULL when it was never held.
-- duration_ms stays the total from first byte to last, so the time the
-- server took is duration_ms - hold_ms (F-09: operator wait is not latency).
-- Additive; reversed with: ALTER TABLE exchange DROP COLUMN hold_ms;
ALTER TABLE exchange ADD COLUMN hold_ms INTEGER CHECK (hold_ms IS NULL OR hold_ms >= 0);
