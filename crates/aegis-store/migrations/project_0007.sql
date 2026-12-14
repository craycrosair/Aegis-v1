-- The Aegis tool that made a request, where `source` alone cannot say:
-- requests Intruder, the scanner, Sequencer or the crawler send are
-- 'repeater' sends (made by Aegis, not proxied) with the tool named here.
ALTER TABLE exchange ADD COLUMN tool TEXT
    CHECK (tool IS NULL
        OR (source = 'repeater' AND tool IN ('intruder', 'scanner', 'sequencer', 'crawler')));
