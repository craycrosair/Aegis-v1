-- What became of an issue, beyond a scan's own view (0.12.1, reviews RX-4 and
-- RX-5). Additive; migrations/down/project_0023.sql takes it back to 22.
--
-- fixed_at: when the tester marked the issue as fixed. Apart from
-- dismissed_at, which says that it is no real issue and which a new sighting
-- leaves alone: a sighting from after this time clears it, so a fix that
-- breaks again is open again. Apart from retest_clean_at, which is what a scan
-- saw and not what a person checked.
ALTER TABLE scan_issue ADD COLUMN fixed_at INTEGER;
-- retest_unproven: 1 when the last active scan re-tested the open issue's
-- place and did not see it, which its check cannot take as proof that it is
-- gone. retest_note is empty then: that one says why there was no re-test.
ALTER TABLE scan_issue ADD COLUMN retest_unproven INTEGER NOT NULL DEFAULT 0;
