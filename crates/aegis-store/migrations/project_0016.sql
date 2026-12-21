-- What became of a scan issue after it was found (0.12.0).
--
-- retest_clean_at: when an active scan last sent every probe of this issue's
-- check to this issue's exact place, had each one answered, and found
-- nothing. Shown as "Not found in last scan". Never set from a passive scan
-- (a page that no longer shows a weakness proves nothing), never for an
-- out-of-band check (a callback can come later), and cleared when the issue
-- is seen again or the operator reopens it. The issue and its occurrences
-- are kept either way.
--
-- dismissed_at: when the operator dismissed the issue (a false positive, or
-- accepted); cleared when they reopen it. A later sighting does not undo a
-- dismissal.
--
-- Additive; migrations/down/project_0016.sql takes it back to 15.
ALTER TABLE scan_issue ADD COLUMN retest_clean_at INTEGER;
ALTER TABLE scan_issue ADD COLUMN dismissed_at INTEGER;
